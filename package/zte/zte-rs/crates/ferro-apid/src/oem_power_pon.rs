// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 6:
//! 1. Power Saving (`GET/POST /api/system/power-save`):
//!    - Persists `/etc/config/ferro_power_save`
//!    - Toggles LAN port EEE (`ethtool --set-eee <port> eee on/off`, graceful if unsupported)
//!    - Toggles optional 2.5G->1G LAN downspeed (`ethtool -s <port> autoneg on advertise ...`)
//!    - Toggles CPU scaling governor (`/sys/devices/system/cpu/cpufreq/policy*/scaling_governor`)
//!    - Manages tagged Wi-Fi sleep cron entries (`# ferro-wifi-sleep-off` / `# ferro-wifi-sleep-on`)
//!      in `/etc/crontabs/root` without disturbing any other cron jobs
//! 2. PON Rogue-ONT Self-Check Toggle & Alarm History (`GET/POST /api/wan/pon-alarms`):
//!    - Persists `rogue_check_enabled` + optical thresholds in `/etc/config/ferro_pon_guard`
//!      (and mirrors `rogue_check_enabled` into existing `/etc/config/zte_pon` when present)
//!    - Evaluates live optical LOS / LOF / HIGH_TEMP / LOW_RX / ROGUE_TX telemetry
//!    - Maintains a bounded JSONL ring log (`/var/log/ferro-pon-alarms.jsonl`, max 128 entries)
//!      supporting `action: "set_rogue_check"`, `action: "clear"`, and `action: "self_check"`
//! 3. One-Click Single/Dual-Uplink Wizard (`GET/POST /api/wan/uplink-wizard`):
//!    - Modes: `single_pon`, `single_lan`, `dual_failover`, `dual_balance`
//!    - Losslessly reads/edits `/etc/config/network`, `/etc/ferro/mwan-isp.json`,
//!      `/etc/config/firewall` (when present), and `/etc/config/ferro_uplink`
//!    - Commits atomically via `commit_timed_tx` with strict anti-brick `br-lan` validation

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use ferro_common::json::JsonValue;
use ferro_common::uci::{validate_uci_strict, UciPackage};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, has_pon_hardware_node,
    is_port_available_for_wan_bridge, lock_net_op, parse_uci_file,
    ports_occupied_by_other_bridges, validate_mgmt_bridge_candidate, write_board_header,
};
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::json::{extract_json_bool_flex, extract_json_u64_flex};
use crate::infra::sys::{is_live_openwrt_sysroot, read_sys_str, write_atomic_mode};
use crate::infra::tx::{
    commit_timed_tx, confirm_tx, rollback_tx, ReloadHook, TxBundle, TxCommitResult, TxError,
    TxFileChange, DEFAULT_MIN_CONFIRM_MS, DEFAULT_TX_TIMEOUT_SECS,
};
use crate::infra::tx_schema::{validate_firewall_uci, validate_mwan_bundle, validate_network_uci};
use crate::live_hw::{fetch_pon_detail, run_cmd_capture_timeout};
use crate::mwan_isp::MWAN_ISP_REL_PATH;
use crate::oem_ops::{commit_cron_files, read_crontab_file, CRON_LOCK};
use crate::receipt::HwProgrammed;
use crate::snapshot::{discover_physical_nics, resolve_in_sysroot, BoardCapabilities};
use crate::wan_mode::{
    net_tx_status, network_uci_path, schedule_live_network_reload, UciDocument,
    ALLOWED_BRIDGE_PORTS,
};

pub const POWER_SAVE_UCI_PKG: &str = "ferro_power_save";
pub const POWER_SAVE_UCI_PATH: &str = "/etc/config/ferro_power_save";
pub const CRONTAB_ROOT_PATH: &str = "/etc/crontabs/root";
pub const WIFI_SLEEP_OFF_TAG: &str = "# ferro-wifi-sleep-off";
pub const WIFI_SLEEP_ON_TAG: &str = "# ferro-wifi-sleep-on";

pub const PON_GUARD_UCI_PKG: &str = "ferro_pon_guard";
pub const PON_GUARD_UCI_PATH: &str = "/etc/config/ferro_pon_guard";
pub const PON_ALARM_LOG_PATH: &str = "/var/log/ferro-pon-alarms.jsonl";
pub const MAX_PON_ALARM_ENTRIES: usize = 128;
const MAX_PON_ALARM_LOG_BYTES: usize = 128 * 1024;
const ALARM_DEDUP_WINDOW_SECS: u64 = 300;
const ROGUE_CHECK_KNOBS: [&str; 3] = [
    "/sys/class/pon/pon0/rogue_check",
    "/sys/class/pon/rogue_check",
    "/sys/kernel/debug/zx279133_pon/rogue_check",
];

pub const UPLINK_WIZARD_UCI_PKG: &str = "ferro_uplink";
pub const UPLINK_WIZARD_UCI_PATH: &str = "/etc/config/ferro_uplink";

static POWER_SAVE_LOCK: Mutex<()> = Mutex::new(());
static PON_ALARM_LOCK: Mutex<()> = Mutex::new(());

// ============================================================================
// Common small helpers
// ============================================================================

fn is_truthy_str(val: Option<&str>) -> bool {
    matches!(val.map(str::trim), Some("1" | "true" | "yes" | "on"))
}

fn is_valid_port_ident(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 15
        && !port.starts_with('-')
        && port
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Strictly parse `"HH:MM"` (24-hour zero-padded).
pub fn parse_hh_mm(raw: &str) -> Option<(u8, u8)> {
    let t = raw.trim();
    let b = t.as_bytes();
    if b.len() != 5 || b[2] != b':' {
        return None;
    }
    if !b[0].is_ascii_digit()
        || !b[1].is_ascii_digit()
        || !b[3].is_ascii_digit()
        || !b[4].is_ascii_digit()
    {
        return None;
    }
    let hh = (b[0] - b'0') * 10 + (b[1] - b'0');
    let mm = (b[3] - b'0') * 10 + (b[4] - b'0');
    if hh <= 23 && mm <= 59 {
        Some((hh, mm))
    } else {
        None
    }
}

fn format_hh_mm(hh: u8, mm: u8) -> String {
    format!("{hh:02}:{mm:02}")
}

fn find_ethtool_bin() -> Option<&'static str> {
    for p in ["/usr/sbin/ethtool", "/sbin/ethtool", "/usr/bin/ethtool"] {
        if Path::new(p).is_file() {
            return Some(p);
        }
    }
    None
}

fn root_or_slash(sysroot: Option<&Path>) -> &Path {
    sysroot.unwrap_or_else(|| Path::new("/"))
}

// ============================================================================
// 1. Power Saving (`GET/POST /api/system/power-save`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerSaveConfig {
    pub low_power_mode: bool,
    previous_governor: Option<String>,
    pub lan_eee_enabled: bool,
    pub lan_downspeed_1g: bool,
    pub wifi_sleep_enabled: bool,
    pub wifi_sleep_start: String,
    pub wifi_sleep_end: String,
}

impl Default for PowerSaveConfig {
    fn default() -> Self {
        Self {
            low_power_mode: false,
            previous_governor: None,
            lan_eee_enabled: false,
            lan_downspeed_1g: false,
            wifi_sleep_enabled: false,
            wifi_sleep_start: "23:00".to_string(),
            wifi_sleep_end: "07:00".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
struct LanPortPowerStatus {
    port: String,
    up: bool,
    speed_mbps: u64,
    advertised_max_mbps: Option<u64>,
    capable_2p5g: bool,
    eee_supported: bool,
    eee_enabled: Option<bool>,
    downspeed_applied: bool,
    note: String,
}

#[derive(Clone, Debug)]
struct CpufreqPowerStatus {
    supported: bool,
    governor: String,
    available_governors: Vec<String>,
    cur_freq_khz: Option<u64>,
    policy_paths: Vec<PathBuf>,
}

fn load_power_save_config(sysroot: Option<&Path>) -> (PowerSaveConfig, bool) {
    let path = resolve_in_sysroot(sysroot, POWER_SAVE_UCI_PATH);
    let existed = path.exists();
    let Ok(pkg) = UciPackage::load_or_empty(root_or_slash(sysroot), POWER_SAVE_UCI_PKG) else {
        return (PowerSaveConfig::default(), existed);
    };
    let Some(sec) = pkg
        .section_by_name("main")
        .or_else(|| pkg.sections_of_type("power_save").into_iter().next())
        .or_else(|| pkg.sections().first())
    else {
        return (PowerSaveConfig::default(), existed);
    };
    let start = sec
        .get("wifi_sleep_start")
        .filter(|s| parse_hh_mm(s).is_some())
        .unwrap_or("23:00")
        .to_string();
    let end = sec
        .get("wifi_sleep_end")
        .filter(|s| parse_hh_mm(s).is_some())
        .unwrap_or("07:00")
        .to_string();
    (
        PowerSaveConfig {
            low_power_mode: is_truthy_str(sec.get("low_power_mode")),
            previous_governor: sec.get("previous_governor").map(str::to_owned),
            lan_eee_enabled: is_truthy_str(sec.get("lan_eee_enabled")),
            lan_downspeed_1g: is_truthy_str(sec.get("lan_downspeed_1g")),
            wifi_sleep_enabled: is_truthy_str(sec.get("wifi_sleep_enabled")),
            wifi_sleep_start: start,
            wifi_sleep_end: end,
        },
        existed,
    )
}

fn power_save_change(sysroot: Option<&Path>, cfg: &PowerSaveConfig) -> Result<TxFileChange, String> {
    let root = root_or_slash(sysroot);
    let mut pkg = UciPackage::load_or_empty(root, POWER_SAVE_UCI_PKG)
        .map_err(|e| format!("读取 power-save 配置失败: {e}"))?;
    pkg.ensure_named_section("power_save", "main");
    if let Some(gov) = &cfg.previous_governor {
        pkg.set("main", "previous_governor", gov);
    } else {
        pkg.delete_option("main", "previous_governor");
    }
    pkg.set("main", "low_power_mode", if cfg.low_power_mode { "1" } else { "0" });
    pkg.set("main", "lan_eee_enabled", if cfg.lan_eee_enabled { "1" } else { "0" });
    pkg.set("main", "lan_downspeed_1g", if cfg.lan_downspeed_1g { "1" } else { "0" });
    pkg.set("main", "wifi_sleep_enabled", if cfg.wifi_sleep_enabled { "1" } else { "0" });
    pkg.set("main", "wifi_sleep_start", &cfg.wifi_sleep_start);
    pkg.set("main", "wifi_sleep_end", &cfg.wifi_sleep_end);
    let rendered = pkg.render();
    Ok(TxFileChange::uci(POWER_SAVE_UCI_PKG, POWER_SAVE_UCI_PATH, rendered, 0o644))
}

/// Update only the tagged Wi-Fi sleep cron lines (`# ferro-wifi-sleep-off` / `# ferro-wifi-sleep-on`)
/// while preserving all other cron jobs verbatim.
pub fn update_wifi_sleep_cron_content(
    existing: &str,
    enabled: bool,
    start: (u8, u8),
    end: (u8, u8),
) -> String {
    let mut out = String::new();
    for line in existing.split_inclusive('\n') {
        let lower = line.trim_end().to_ascii_lowercase();
        if !lower.ends_with(WIFI_SLEEP_OFF_TAG) && !lower.ends_with(WIFI_SLEEP_ON_TAG) {
            out.push_str(line);
        }
    }
    if enabled {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        let (sh, sm) = start;
        let (eh, em) = end;
        out.push_str(&format!("{sm} {sh} * * * /sbin/wifi down {WIFI_SLEEP_OFF_TAG}\n"));
        out.push_str(&format!("{em} {eh} * * * /sbin/wifi up {WIFI_SLEEP_ON_TAG}\n"));
    }
    out
}

fn has_wifi_sleep_cron_entries(sysroot: Option<&Path>) -> bool {
    let p = resolve_in_sysroot(sysroot, CRONTAB_ROOT_PATH);
    let Ok(raw) = fs::read_to_string(p) else {
        return false;
    };
    let mut has_off = false;
    let mut has_on = false;
    for line in raw.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower.is_empty() || lower.starts_with('#') {
            continue;
        }
        if lower.contains(WIFI_SLEEP_OFF_TAG) {
            has_off = true;
        }
        if lower.contains(WIFI_SLEEP_ON_TAG) {
            has_on = true;
        }
    }
    has_off && has_on
}

fn discover_cpufreq_policies(sysroot: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let policy_root = resolve_in_sysroot(sysroot, "/sys/devices/system/cpu/cpufreq");
    if let Ok(rd) = fs::read_dir(&policy_root) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("policy"))
            .collect();
        names.sort();
        for name in names {
            let p = policy_root.join(name);
            if p.join("scaling_governor").exists() {
                out.push(p);
            }
        }
    }
    if out.is_empty() {
        let cpu0 = resolve_in_sysroot(sysroot, "/sys/devices/system/cpu/cpu0/cpufreq");
        if cpu0.join("scaling_governor").exists() {
            out.push(cpu0);
        }
    }
    out
}

fn probe_cpufreq_power(sysroot: Option<&Path>) -> CpufreqPowerStatus {
    let policies = discover_cpufreq_policies(sysroot);
    let Some(first) = policies.first() else {
        return CpufreqPowerStatus {
            supported: false,
            governor: String::new(),
            available_governors: Vec::new(),
            cur_freq_khz: None,
            policy_paths: Vec::new(),
        };
    };
    let governor = read_sys_str(&first.join("scaling_governor")).unwrap_or_default();
    let available_governors = read_sys_str(&first.join("scaling_available_governors"))
        .map(|raw| {
            raw.split_ascii_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let cur_freq_khz = read_sys_str(&first.join("scaling_cur_freq"))
        .and_then(|s| s.parse::<u64>().ok());
    CpufreqPowerStatus {
        supported: true,
        governor,
        available_governors,
        cur_freq_khz,
        policy_paths: policies,
    }
}

const SCHEDUTIL_IDLE_MIN_KHZ: u64 = 500_000;
const SCHEDUTIL_UP_RATE_LIMIT_US: &str = "2000\n";
const SCHEDUTIL_DOWN_RATE_LIMIT_US: &str = "50000\n";
const SCHEDUTIL_RATE_LIMIT_US: &str = "25000\n";

fn write_schedutil_rate_limits(su_dir: &Path) {
    let up_rl = su_dir.join("up_rate_limit_us");
    let down_rl = su_dir.join("down_rate_limit_us");
    if up_rl.exists() || down_rl.exists() {
        if up_rl.exists() {
            let _ = fs::write(&up_rl, SCHEDUTIL_UP_RATE_LIMIT_US);
        }
        if down_rl.exists() {
            let _ = fs::write(&down_rl, SCHEDUTIL_DOWN_RATE_LIMIT_US);
        }
    } else {
        let rl = su_dir.join("rate_limit_us");
        if rl.exists() {
            let _ = fs::write(&rl, SCHEDUTIL_RATE_LIMIT_US);
        }
    }
}

fn lower_policy_min_freq_for_schedutil(pol: &Path) -> Option<u64> {
    let min_path = pol.join("scaling_min_freq");
    if !min_path.exists() {
        return None;
    }
    let cur_min = read_sys_str(&min_path).and_then(|s| s.parse::<u64>().ok());
    if cur_min.is_some_and(|v| v <= SCHEDUTIL_IDLE_MIN_KHZ) {
        return cur_min;
    }
    let target_khz = match read_sys_str(&pol.join("scaling_available_frequencies")) {
        Some(raw) => {
            let freqs: Vec<u64> = raw
                .split_ascii_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if freqs.contains(&SCHEDUTIL_IDLE_MIN_KHZ) {
                SCHEDUTIL_IDLE_MIN_KHZ
            } else if let Some(&lowest) = freqs.iter().min() {
                if cur_min.is_some_and(|c| lowest >= c) {
                    return cur_min;
                }
                lowest
            } else {
                SCHEDUTIL_IDLE_MIN_KHZ
            }
        }
        None => SCHEDUTIL_IDLE_MIN_KHZ,
    };
    let _ = fs::write(&min_path, format!("{target_khz}\n"));
    Some(target_khz)
}

fn apply_cpu_governor(
    sysroot: Option<&Path>,
    cpufreq: &CpufreqPowerStatus,
    target: &str,
    warnings: &mut Vec<String>,
) -> bool {
    let mut any_ok = false;
    let mut lowered_min_khz: Option<u64> = None;
    for pol in &cpufreq.policy_paths {
        let gov_path = pol.join("scaling_governor");
        if gov_path.exists() {
            match fs::write(&gov_path, format!("{target}\n")) {
                Ok(()) => {
                    any_ok = true;
                    if target == "schedutil" {
                        if let Some(khz) = lower_policy_min_freq_for_schedutil(pol) {
                            lowered_min_khz = Some(khz);
                        }
                        write_schedutil_rate_limits(&pol.join("schedutil"));
                    }
                }
                Err(e) => warnings.push(format!(
                    "设置 CPU 调频策略 {} 失败 ({}): {e}",
                    target,
                    gov_path.display()
                )),
            }
        }
    }
    if any_ok && target == "schedutil" {
        write_schedutil_rate_limits(&resolve_in_sysroot(
            sysroot,
            "/sys/devices/system/cpu/cpufreq/schedutil",
        ));
    }
    // Mirror governor (and lowered schedutil idle floor) into /etc/config/cpufreq if present so setting persists across reboot.
    let cpufreq_uci = resolve_in_sysroot(sysroot, "/etc/config/cpufreq");
    if any_ok && cpufreq_uci.exists() {
        if let Ok(mut pkg) = UciPackage::load(root_or_slash(sysroot), "cpufreq") {
            let sec_ref = pkg
                .sections()
                .iter()
                .enumerate()
                .find(|(_, s)| matches!(s.stype(), "cpufreq" | "settings"))
                .map(|(idx, s)| {
                    s.name()
                        .filter(|n| !n.is_empty())
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("@{}[{idx}]", s.stype()))
                });
            if let Some(sref) = sec_ref {
                pkg.set(&sref, "governor", target);
                if target == "schedutil" {
                    let cur_uci_min = pkg
                        .get(&sref, "minfreq")
                        .and_then(|v| v.parse::<u64>().ok());
                    let persist_min = lowered_min_khz.unwrap_or(SCHEDUTIL_IDLE_MIN_KHZ);
                    if cur_uci_min.map(|v| v > persist_min).unwrap_or(true) {
                        pkg.set(&sref, "minfreq", &persist_min.to_string());
                    }
                }
                let rendered = pkg.render();
                if validate_uci_strict(&rendered).is_ok() {
                    if let Err(e) = write_atomic_mode(&cpufreq_uci, rendered.as_bytes(), 0o644) {
                        warnings.push(format!("保存 CPU 调频策略失败: {e}"));
                    }
                }
            }
        }
    }
    if !any_ok {
        warnings.push("未能实时写入 CPU scaling_governor".to_string());
    }
    any_ok
}

fn discover_lan_ports_for_power(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    let port_is_2p5g = |name: &str| -> bool {
        if board.ports.iter().any(|p| p.id == name && p.max_mbps >= 2_500) {
            return true;
        }
        let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{name}"));
        let speed = read_sys_str(&net_dir.join("speed"))
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if speed >= 2_500 {
            return true;
        }
        let max_speed = read_sys_str(&net_dir.join("max_speed"))
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        max_speed >= 2_500
    };

    for &lan in board.lan_ifnames {
        if !is_valid_port_ident(lan) || seen.contains(lan) {
            continue;
        }
        let exists = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{lan}")).exists();
        if exists || sysroot.is_none() {
            seen.insert(lan.to_string());
            out.push((lan.to_string(), port_is_2p5g(lan)));
        }
    }

    if out.is_empty() {
        for p in &board.ports {
            if matches!(p.role, "lan" | "wan")
                && p.kind == "rj45"
                && is_valid_port_ident(&p.id)
                && !seen.contains(&p.id)
            {
                let exists = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{}", p.id)).exists();
                if exists || sysroot.is_none() {
                    seen.insert(p.id.clone());
                    out.push((p.id.clone(), p.max_mbps >= 2_500 || port_is_2p5g(&p.id)));
                }
            }
        }
    }

    if out.is_empty() {
        for nic in discover_physical_nics(sysroot) {
            if is_valid_port_ident(&nic.name)
                && !nic.name.starts_with("pon")
                && !nic.name.starts_with("fttr")
                && !seen.contains(&nic.name)
            {
                let cap25 = nic.speed_mbps >= 2_500 || port_is_2p5g(&nic.name);
                seen.insert(nic.name.clone());
                out.push((nic.name, cap25));
            }
        }
    }

    out
}

fn parse_ethtool_show_eee(stdout: &str, stderr: &str) -> (bool, Option<bool>) {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    if combined.contains("not supported") || combined.contains("operation not supported") {
        return (false, None);
    }
    let mut saw_header = false;
    for line in stdout.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if lower.starts_with("eee settings for ") {
            saw_header = true;
            continue;
        }
        if lower.starts_with("eee status:") {
            if lower.contains("not supported") {
                return (false, None);
            }
            if lower.contains("enabled") {
                return (true, Some(true));
            }
            if lower.contains("disabled") {
                return (true, Some(false));
            }
        }
        // OpenWrt 25.12 netlink ethtool prints the status line directly under
        // "EEE settings for <dev>:" without the legacy "EEE status:" prefix:
        //   "disabled", "enabled - inactive", "enabled - active"
        if saw_header {
            if lower == "enabled"
                || lower.starts_with("enabled ")
                || lower.starts_with("enabled-")
            {
                return (true, Some(true));
            }
            if lower == "disabled"
                || lower.starts_with("disabled ")
                || lower.starts_with("disabled-")
            {
                return (true, Some(false));
            }
        }
    }
    (false, None)
}

fn advertised_max_mbps(output: &str) -> Option<u64> {
    // Only local advertised modes, not "Supported" or "Link partner advertised".
    let mut lines = output.lines().map(str::trim);
    let first = lines.find_map(|line| line.strip_prefix("Advertised link modes:"))?;
    std::iter::once(first)
        .chain(lines.take_while(|line| !line.contains(':')))
        .flat_map(str::split_ascii_whitespace)
        .filter_map(|mode| mode.split_once("base")?.0.parse::<u64>().ok())
        .max()
}

fn restore_lan_speed(bin: &str, port: &str) -> Result<(), String> {
    let args = ["-s", port, "autoneg", "on", "advertise", "0x80000000002f"];
    if matches!(run_cmd_capture_timeout(bin, &args, 2000), Ok((0, _, _))) {
        return Ok(());
    }
    match run_cmd_capture_timeout(bin, &args[..4], 2000) {
        Ok((0, _, _)) => Ok(()),
        Ok((code, _, err)) => Err(format!("exit={code}: {}", err.trim())),
        Err(e) => Err(e),
    }
}

fn probe_lan_ports_power(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    cfg: &PowerSaveConfig,
) -> (Vec<LanPortPowerStatus>, bool) {
    let live = is_live_openwrt_sysroot(sysroot);
    let ethtool = if live { find_ethtool_bin() } else { None };
    let mut ethtool_available = ethtool.is_some();
    let ports = discover_lan_ports_for_power(sysroot, board);
    let mut out = Vec::with_capacity(ports.len());

    for (port, capable_2p5g) in ports {
        let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{port}"));
        let carrier = read_sys_str(&net_dir.join("carrier")).map(|s| s == "1");
        let oper = read_sys_str(&net_dir.join("operstate"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let up = carrier.unwrap_or_else(|| oper == "up");
        let speed_mbps = read_sys_str(&net_dir.join("speed"))
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u64)
            .unwrap_or(0);

        let (eee_supported, eee_enabled, note) = if let Some(bin) = ethtool {
            match run_cmd_capture_timeout(bin, &["--show-eee", &port], 1500) {
                Ok((0, stdout, stderr)) => {
                    let (sup, en) = parse_ethtool_show_eee(&stdout, &stderr);
                    (
                        sup,
                        en,
                        if sup {
                            String::new()
                        } else {
                            "驱动不支持 EEE".to_string()
                        },
                    )
                }
                Ok((_, stdout, stderr)) => {
                    let (sup, en) = parse_ethtool_show_eee(&stdout, &stderr);
                    (
                        sup,
                        en,
                        if sup {
                            String::new()
                        } else {
                            "驱动不支持 EEE".to_string()
                        },
                    )
                }
                Err(_) => (false, None, "ethtool 查询超时".to_string()),
            }
        } else {
            // Sysroot / test fixture probe
            let sup_file = net_dir.join("eee_supported");
            let en_file = net_dir.join("eee_enabled");
            if sup_file.exists() {
                ethtool_available = true;
                let sup = is_truthy_str(read_sys_str(&sup_file).as_deref());
                let en = if sup {
                    read_sys_str(&en_file).map(|v| is_truthy_str(Some(&v)))
                } else {
                    None
                };
                (
                    sup,
                    en,
                    if sup {
                        String::new()
                    } else {
                        "驱动不支持 EEE".to_string()
                    },
                )
            } else {
                (
                    false,
                    None,
                    if live {
                        "系统未安装 ethtool".to_string()
                    } else {
                        "离线/测试环境未提供 EEE 探测".to_string()
                    },
                )
            }
        };

        let advertised_max_mbps = if let Some(bin) = ethtool {
            match run_cmd_capture_timeout(bin, &[&port], 1500) {
                Ok((0, out, _)) => advertised_max_mbps(&out),
                _ => None,
            }
        } else if sysroot.is_some() {
            read_sys_str(&net_dir.join("advertised_mode"))
                .and_then(|m| advertised_max_mbps(&format!("Advertised link modes: {m}")))
        } else {
            None
        };
        let downspeed_applied = capable_2p5g && cfg.lan_downspeed_1g && advertised_max_mbps == Some(1000);
        out.push(LanPortPowerStatus {
            port,
            up,
            speed_mbps,
            advertised_max_mbps,
            capable_2p5g,
            eee_supported,
            eee_enabled,
            downspeed_applied,
            note,
        });
    }

    (out, ethtool_available)
}

fn apply_lan_power_settings(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    cfg: &PowerSaveConfig,
    prev: &PowerSaveConfig,
    warnings: &mut Vec<String>,
) -> (Vec<LanPortPowerStatus>, bool, bool) {
    let live = is_live_openwrt_sysroot(sysroot);
    let ethtool = if live { find_ethtool_bin() } else { None };
    let effective_eee = cfg.low_power_mode || cfg.lan_eee_enabled;
    let ports = discover_lan_ports_for_power(sysroot, board);
    let mut any_hw_applied = false;
    let eee_changed = effective_eee != (prev.low_power_mode || prev.lan_eee_enabled);
    let cap_changed = cfg.lan_downspeed_1g != prev.lan_downspeed_1g;

    if let Some(bin) = ethtool {
        let eee_arg = if effective_eee { "on" } else { "off" };
        for (port, capable_2p5g) in &ports {
            if eee_changed {
                match run_cmd_capture_timeout(bin, &["--set-eee", port, "eee", eee_arg], 2000) {
                    Ok((0, _, _)) => {
                        any_hw_applied = true;
                    }
                    Ok((_, _, stderr)) => {
                        let msg = stderr.trim();
                        if msg.to_ascii_lowercase().contains("not supported") {
                            warnings.push(format!("网口 {port} 驱动不支持 EEE，已跳过"));
                        } else if !msg.is_empty() {
                            warnings.push(format!("网口 {port} 设置 EEE 跳过: {msg}"));
                        }
                    }
                    Err(e) => warnings.push(format!("网口 {port} 执行 ethtool 失败: {e}")),
                }
            }

            if *capable_2p5g && cap_changed {
                if cfg.lan_downspeed_1g {
                    match run_cmd_capture_timeout(
                        bin,
                        &["-s", port, "autoneg", "on", "advertise", "0x02f"],
                        2000,
                    ) {
                        Ok((0, _, _)) => any_hw_applied = true,
                        Ok((_, _, stderr)) => warnings.push(format!(
                            "网口 {port} 降速 1G 节能失败（已忽略）: {}",
                            stderr.trim()
                        )),
                        Err(e) => warnings.push(format!("网口 {port} 降速 1G 执行失败: {e}")),
                    }
                } else {
                    // Restore full 2.5G + 1G + 100M + 10M negotiation when disabling 1G cap
                    match restore_lan_speed(bin, port) {
                        Ok(()) => any_hw_applied = true,
                        Err(e) => warnings.push(format!("网口 {port} 恢复自动协商失败: {e}")),
                    }
                }
            }
        }
    } else if sysroot.is_some() {
        // Deterministic sysroot test simulation: update eee_enabled / advertised_mode ONLY when fixture supports it.
        for (port, capable_2p5g) in &ports {
            let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{port}"));
            if eee_changed && is_truthy_str(read_sys_str(&net_dir.join("eee_supported")).as_deref()) {
                any_hw_applied |= fs::write(
                    net_dir.join("eee_enabled"),
                    if effective_eee { "1\n" } else { "0\n" },
                ).is_ok();
            }
            if *capable_2p5g && cap_changed && net_dir.join("advertised_mode").exists() {
                any_hw_applied |= fs::write(
                    net_dir.join("advertised_mode"),
                    if cfg.lan_downspeed_1g { "1000baseT/Full\n" } else { "2500baseT/Full\n" },
                ).is_ok();
            }
        }
    } else if effective_eee || cfg.lan_downspeed_1g {
        warnings.push("系统未安装 ethtool，无法下发网口 EEE/降速指令（已保存配置）".to_string());
    }

    let (statuses, ethtool_avail) = probe_lan_ports_power(sysroot, board, cfg);
    (statuses, ethtool_avail, any_hw_applied)
}

#[allow(clippy::too_many_arguments)]
/// Re-assert the saved LAN power-saving policy (`ferro_power_save`) at boot.
///
/// `apply_lan_power_settings()` only pushes hardware changes when the UCI config
/// differs from its previous value (`eee_changed` / `cap_changed`).  After a
/// reboot the PHY returns to its power-on defaults (RTL8221B: EEE enabled, all
/// speeds advertised), so `lan_eee_enabled=0`/`low_power_mode=0` leaves EEE
/// actually enabled and `lan_downspeed_1g=1` would be silently lost until the
/// user re-saves the form.  This idempotent boot pass compares the live PHY
/// state with the stored policy and only invokes ethtool when they differ.
pub fn reconcile_lan_power_save_on_boot(sysroot: Option<&Path>) {
    let live = is_live_openwrt_sysroot(sysroot);
    let ethtool = if live { find_ethtool_bin() } else { None };
    let (cfg, _) = load_power_save_config(sysroot);
    let effective_eee = cfg.low_power_mode || cfg.lan_eee_enabled;
    let board = BoardCapabilities::detect(sysroot);
    let ports = discover_lan_ports_for_power(sysroot, &board);
    if let Some(bin) = ethtool {
        for (port, capable_2p5g) in &ports {
            let p = port.as_str();
            if let Ok((0, stdout, stderr)) = run_cmd_capture_timeout(bin, &["--show-eee", p], 1500) {
                let (supported, enabled) = parse_ethtool_show_eee(&stdout, &stderr);
                if supported {
                    if let Some(cur) = enabled {
                        if cur != effective_eee {
                            let arg = if effective_eee { "on" } else { "off" };
                            let _ = run_cmd_capture_timeout(bin, &["--set-eee", p, "eee", arg], 2000);
                        }
                    }
                }
            }
            if *capable_2p5g && cfg.lan_downspeed_1g {
                if let Ok((0, out, _)) = run_cmd_capture_timeout(bin, &[p], 1500) {
                    if advertised_max_mbps(&out).is_some_and(|m| m > 1000) {
                        let _ = run_cmd_capture_timeout(
                            bin,
                            &["-s", p, "autoneg", "on", "advertise", "0x02f"],
                            2000,
                        );
                    }
                }
            }
        }
    } else if sysroot.is_some() {
        // Deterministic sysroot test simulation (mirrors apply_lan_power_settings).
        for (port, capable_2p5g) in &ports {
            let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{port}"));
            if is_truthy_str(read_sys_str(&net_dir.join("eee_supported")).as_deref()) {
                if let Some(cur) =
                    read_sys_str(&net_dir.join("eee_enabled")).map(|v| is_truthy_str(Some(&v)))
                {
                    if cur != effective_eee {
                        let _ = fs::write(
                            net_dir.join("eee_enabled"),
                            if effective_eee { "1\n" } else { "0\n" },
                        );
                    }
                }
            }
            if *capable_2p5g && cfg.lan_downspeed_1g && net_dir.join("advertised_mode").exists() {
                let _ = fs::write(net_dir.join("advertised_mode"), "1000baseT/Full\n");
            }
        }
    }
}

fn render_power_save_json(
    board: &BoardCapabilities,
    cfg: &PowerSaveConfig,
    cpufreq: &CpufreqPowerStatus,
    lan_ports: &[LanPortPowerStatus],
    ethtool_available: bool,
    cron_installed: bool,
    cron_supported: bool,
    applied_live: Option<(bool, bool)>,
    warnings: &[String],
    receipt: &crate::receipt::Receipt5D,
) -> String {
    let lan_eee_supported = lan_ports.iter().any(|p| p.eee_supported);
    let lan_downspeed_supported = ethtool_available && lan_ports.iter().any(|p| p.capable_2p5g);
    let effective_eee = cfg.low_power_mode || cfg.lan_eee_enabled;

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    write_board_header(&mut w, board);

    w.key_obj("config");
    w.kv_bool("low_power_mode", cfg.low_power_mode);
    w.kv_bool("lan_eee_enabled", cfg.lan_eee_enabled);
    w.kv_bool("lan_downspeed_1g", cfg.lan_downspeed_1g);
    w.kv_bool("wifi_sleep_enabled", cfg.wifi_sleep_enabled);
    w.kv_str("wifi_sleep_start", &cfg.wifi_sleep_start);
    w.kv_str("wifi_sleep_end", &cfg.wifi_sleep_end);
    w.end_obj();

    w.key_obj("live");
    w.kv_str("cpu_governor", &cpufreq.governor);
    w.key_arr("cpu_available_governors");
    for g in &cpufreq.available_governors {
        w.val_str(g);
    }
    w.end_arr();
    match cpufreq.cur_freq_khz {
        Some(khz) => w.kv_u64("cpu_cur_freq_khz", khz),
        None => w.kv_null("cpu_cur_freq_khz"),
    }
    w.kv_bool("effective_eee_enabled", effective_eee);
    w.kv_bool("wifi_sleep_cron_installed", cron_installed);
    w.key_arr("lan_ports");
    for p in lan_ports {
        w.begin_obj();
        w.kv_str("port", &p.port);
        w.kv_bool("up", p.up);
        w.kv_u64("speed_mbps", p.speed_mbps);
        w.kv_bool("capable_2p5g", p.capable_2p5g);
        w.kv_bool("eee_supported", p.eee_supported);
        match p.eee_enabled {
            Some(v) => w.kv_bool("eee_enabled", v),
            None => w.kv_null("eee_enabled"),
        }
        w.kv_bool("eee_requested", effective_eee);
        match p.advertised_max_mbps {
            Some(speed) => w.kv_u64("advertised_max_mbps", speed),
            None => w.kv_null("advertised_max_mbps"),
        }
        w.kv_bool("downspeed_applied", p.downspeed_applied);
        w.kv_str("note", &p.note);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();

    w.key_obj("capabilities");
    w.kv_bool("cpufreq_supported", cpufreq.supported);
    w.kv_bool("ethtool_available", ethtool_available);
    w.kv_bool("lan_eee_supported", lan_eee_supported);
    w.kv_bool("lan_downspeed_supported", lan_downspeed_supported);
    w.kv_bool("wifi_sleep_supported", board.has_wifi);
    w.kv_bool("cron_supported", cron_supported);
    w.end_obj();

    if let Some((live, reloaded)) = applied_live {
        w.kv_bool("saved", true);
        w.kv_bool("applied_live", live);
        w.kv_bool("cron_reloaded", reloaded);
        w.kv_bool("readback_verified", true);
    }
    w.key_arr("warnings");
    for msg in warnings {
        w.val_str(msg);
    }
    w.end_arr();

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

/// `GET /api/system/power-save`
pub fn handle_system_power_save_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let _g = POWER_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (cfg, cfg_exists) = load_power_save_config(sysroot);
    let cpufreq = probe_cpufreq_power(sysroot);
    let (lan_ports, ethtool_avail) = probe_lan_ports_power(sysroot, board, &cfg);
    let cron_installed = has_wifi_sleep_cron_entries(sysroot);
    let cron_supported = resolve_in_sysroot(sysroot, "/etc/crontabs").exists()
        || resolve_in_sysroot(sysroot, "/etc/init.d/cron").exists()
        || sysroot.is_some();

    let has_direct = cfg_exists || cpufreq.supported || !lan_ports.is_empty();
    let hw = if cpufreq.supported || lan_ports.iter().any(|p| p.eee_supported) {
        HwProgrammed::True
    } else {
        HwProgrammed::NotApplicable
    };
    let receipt = build_read_receipt(
        board,
        has_direct,
        hw,
        "power saving state (CPU governor, LAN EEE/downspeed, Wi-Fi sleep cron)",
    );
    HttpResponse::json(
        200,
        render_power_save_json(
            board,
            &cfg,
            &cpufreq,
            &lan_ports,
            ethtool_avail,
            cron_installed,
            cron_supported,
            None,
            &[],
            &receipt,
        ),
    )
}

/// `POST /api/system/power-save`
pub fn handle_system_power_save_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let _g = POWER_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let (prev_cfg, _) = load_power_save_config(sysroot);
    let mut cfg = prev_cfg.clone();

    if let Some(v) = extract_json_bool_flex(body, "low_power_mode") {
        cfg.low_power_mode = v;
    }
    if let Some(v) = extract_json_bool_flex(body, "lan_eee_enabled") {
        cfg.lan_eee_enabled = v;
    }
    if let Some(v) = extract_json_bool_flex(body, "lan_downspeed_1g") {
        cfg.lan_downspeed_1g = v;
    }
    if let Some(v) = extract_json_bool_flex(body, "wifi_sleep_enabled") {
        cfg.wifi_sleep_enabled = v;
    }
    if let Some(s) = extract_json_string(body, "wifi_sleep_start") {
        let Some((hh, mm)) = parse_hh_mm(&s) else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "wifi_sleep_start 格式无效，须为 24 小时制 HH:MM（如 23:00）",
                request_id,
            );
        };
        cfg.wifi_sleep_start = format_hh_mm(hh, mm);
    }
    if let Some(e) = extract_json_string(body, "wifi_sleep_end") {
        let Some((hh, mm)) = parse_hh_mm(&e) else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "wifi_sleep_end 格式无效，须为 24 小时制 HH:MM（如 07:00）",
                request_id,
            );
        };
        cfg.wifi_sleep_end = format_hh_mm(hh, mm);
    }

    let Some(start_hm) = parse_hh_mm(&cfg.wifi_sleep_start) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "wifi_sleep_start 格式无效",
            request_id,
        );
    };
    let Some(end_hm) = parse_hh_mm(&cfg.wifi_sleep_end) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "wifi_sleep_end 格式无效",
            request_id,
        );
    };

    if cfg.wifi_sleep_enabled {
        if !board.has_wifi {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "当前设备未检出 Wi-Fi 无线模块，无法启用 Wi-Fi 定时休眠",
                request_id,
            );
        }
        if start_hm == end_hm {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "Wi-Fi 休眠开始时间与唤醒时间不能相同",
                request_id,
            );
        }
    }

    let mut cpufreq = probe_cpufreq_power(sysroot);
    let mut warnings = Vec::new();
    let skip_cpu_governor = extract_json_bool_flex(body, "skip_cpu_governor").unwrap_or(false);
    let toggled = prev_cfg.low_power_mode != cfg.low_power_mode;
    let preserve_userspace = toggled && !cfg.low_power_mode && cpufreq.governor == "userspace";
    let target = if !toggled || skip_cpu_governor {
        if toggled && !cfg.low_power_mode {
            cfg.previous_governor = None;
        }
        None
    } else if !cfg.low_power_mode {
        let prev = cfg.previous_governor.take();
        if preserve_userspace {
            None
        } else {
            prev
        }
    } else if cpufreq.governor.is_empty() {
        None
    } else {
        let target = ["schedutil", "ondemand", "powersave", "conservative"]
            .into_iter()
            .find(|g| cpufreq.available_governors.iter().any(|s| s == g));
        cfg.previous_governor = target.map(|_| cpufreq.governor.clone());
        target.map(str::to_owned)
    };

    // Stage both files before touching either; hold the shared cron lock through reload.
    let config = match power_save_change(sysroot, &cfg) {
        Ok(change) => change,
        Err(e) => return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, request_id),
    };
    let guard = CRON_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cron_path = resolve_in_sysroot(sysroot, CRONTAB_ROOT_PATH);
    let (existing_cron, _) = match read_crontab_file(&cron_path) {
        Ok(pair) => pair,
        Err(e) => return HttpResponse::error_json(500, "IO_ERROR", &e, request_id),
    };
    let next_cron =
        update_wifi_sleep_cron_content(&existing_cron, cfg.wifi_sleep_enabled, start_hm, end_hm);
    let changed_cron = (next_cron != existing_cron).then_some(next_cron.as_str());
    let reloaded = match commit_cron_files(sysroot, changed_cron, Some(config)) {
        Ok(reloaded) => reloaded,
        Err(e) => return e.to_http_response(request_id),
    };
    let cron_installed = has_wifi_sleep_cron_entries(sysroot);
    drop(guard);

    let mut cpu_applied = false;
    if let Some(target) = target {
        cpu_applied = apply_cpu_governor(sysroot, &cpufreq, &target, &mut warnings);
        cpufreq = probe_cpufreq_power(sysroot);
    } else if toggled && !skip_cpu_governor && !preserve_userspace {
        warnings.push("缺少可用的调频策略或原始记录，已保留当前 CPU 策略".to_string());
    }
    let (lan_ports, ethtool_avail, lan_hw_applied) = apply_lan_power_settings(
        sysroot,
        board,
        &cfg,
        &prev_cfg,
        &mut warnings,
    );
    let live = is_live_openwrt_sysroot(sysroot) && warnings.is_empty();
    let hw_prog = if cpu_applied || lan_hw_applied {
        HwProgrammed::True
    } else {
        HwProgrammed::NotApplicable
    };
    let mut receipt = build_write_receipt(
        board,
        hw_prog,
        format!(
            "power save saved (low_power={}, eee={}, 1g_cap={}, wifi_sleep={})",
            cfg.low_power_mode, cfg.lan_eee_enabled, cfg.lan_downspeed_1g, cfg.wifi_sleep_enabled
        ),
    );

    receipt.runtime_applied = live;
    HttpResponse::json(
        200,
        render_power_save_json(
            board,
            &cfg,
            &cpufreq,
            &lan_ports,
            ethtool_avail,
            cron_installed,
            true,
            Some((live, reloaded)),
            &warnings,
            &receipt,
        ),
    )
}

// ============================================================================
// 2. PON Rogue-ONT Self-Check & Alarm History (`GET/POST /api/wan/pon-alarms`)
// ============================================================================

#[derive(Clone, Debug)]
pub struct PonGuardConfig {
    pub rogue_check_enabled: bool,
    pub high_temp_c: f64,
    pub low_rx_dbm: f64,
    pub high_tx_dbm: f64,
    pub high_bias_ma: f64,
}

impl Default for PonGuardConfig {
    fn default() -> Self {
        Self {
            rogue_check_enabled: true,
            high_temp_c: 75.0,
            low_rx_dbm: -28.0,
            high_tx_dbm: 7.0,
            high_bias_ma: 65.0,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct PonOpticalReading {
    present: bool,
    source: String,
    o_state: String,
    los: Option<bool>,
    lof: Option<bool>,
    tx_fault: Option<bool>,
    rogue_tx: Option<bool>,
    tx_laser: Option<bool>,
    pll_lock: Option<bool>,
    sync_lock: Option<bool>,
    rx_dbm: Option<f64>,
    tx_dbm: Option<f64>,
    temp_c: Option<f64>,
    bias_ma: Option<f64>,
    voltage_v: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PonAlarmEntry {
    pub ts_sec: u64,
    pub code: String,
    pub severity: String,
    pub source: String,
    pub active: bool,
    pub message: String,
    pub rx_dbm: Option<f64>,
    pub tx_dbm: Option<f64>,
    pub temp_c: Option<f64>,
    pub bias_ma: Option<f64>,
}

fn load_pon_guard_config(sysroot: Option<&Path>) -> (PonGuardConfig, bool) {
    let mut cfg = PonGuardConfig::default();
    let guard_path = resolve_in_sysroot(sysroot, PON_GUARD_UCI_PATH);
    if guard_path.exists() {
        if let Ok(pkg) = UciPackage::load(root_or_slash(sysroot), PON_GUARD_UCI_PKG) {
            if let Some(sec) = pkg
                .section_by_name("main")
                .or_else(|| pkg.sections_of_type("pon_guard").into_iter().next())
                .or_else(|| pkg.sections().first())
            {
                if let Some(v) = sec.get("rogue_check_enabled") {
                    cfg.rogue_check_enabled = is_truthy_str(Some(v));
                }
                if let Some(v) = sec.get("high_temp_c").and_then(|s| s.parse::<f64>().ok()) {
                    if v.is_finite() && (40.0..=110.0).contains(&v) {
                        cfg.high_temp_c = v;
                    }
                }
                if let Some(v) = sec.get("low_rx_dbm").and_then(|s| s.parse::<f64>().ok()) {
                    if v.is_finite() && (-40.0..=-10.0).contains(&v) {
                        cfg.low_rx_dbm = v;
                    }
                }
                if let Some(v) = sec.get("high_tx_dbm").and_then(|s| s.parse::<f64>().ok()) {
                    if v.is_finite() && (0.0..=15.0).contains(&v) {
                        cfg.high_tx_dbm = v;
                    }
                }
                if let Some(v) = sec.get("high_bias_ma").and_then(|s| s.parse::<f64>().ok()) {
                    if v.is_finite() && (20.0..=150.0).contains(&v) {
                        cfg.high_bias_ma = v;
                    }
                }
                return (cfg, true);
            }
        }
    }
    // Fallback read from `/etc/config/zte_pon` or `/etc/config/pon` if configured there
    for pkg_name in ["zte_pon", "pon"] {
        let p = resolve_in_sysroot(sysroot, &format!("/etc/config/{pkg_name}"));
        if p.exists() {
            if let Ok(pkg) = UciPackage::load(root_or_slash(sysroot), pkg_name) {
                if let Some(sec) = pkg
                    .section_by_name("main")
                    .or_else(|| pkg.sections().first())
                {
                    if let Some(v) = sec.get("rogue_check_enabled") {
                        cfg.rogue_check_enabled = is_truthy_str(Some(v));
                        return (cfg, true);
                    }
                }
            }
        }
    }
    (cfg, false)
}

fn save_pon_guard_config(sysroot: Option<&Path>, cfg: &PonGuardConfig) -> Result<(), String> {
    let root = root_or_slash(sysroot);
    let mut pkg = UciPackage::load_or_empty(root, PON_GUARD_UCI_PKG)
        .map_err(|e| format!("读取 ferro_pon_guard 失败: {e}"))?;
    pkg.ensure_named_section("pon_guard", "main");
    pkg.set(
        "main",
        "rogue_check_enabled",
        if cfg.rogue_check_enabled { "1" } else { "0" },
    );
    pkg.set("main", "high_temp_c", &format!("{:.1}", cfg.high_temp_c));
    pkg.set("main", "low_rx_dbm", &format!("{:.1}", cfg.low_rx_dbm));
    pkg.set("main", "high_tx_dbm", &format!("{:.1}", cfg.high_tx_dbm));
    pkg.set("main", "high_bias_ma", &format!("{:.1}", cfg.high_bias_ma));
    let rendered = pkg.render();
    validate_uci_strict(&rendered).map_err(|e| format!("ferro_pon_guard UCI 校验失败: {e}"))?;
    write_atomic_mode(
        &resolve_in_sysroot(sysroot, PON_GUARD_UCI_PATH),
        rendered.as_bytes(),
        0o644,
    )?;

    // Mirror `rogue_check_enabled` into existing `/etc/config/zte_pon` (or `/etc/config/pon`)
    // so `zte-pon-mgr` / `zte-pond` stays in sync without fabricating files on non-PON boards.
    for pkg_name in ["zte_pon", "pon"] {
        let p = resolve_in_sysroot(sysroot, &format!("/etc/config/{pkg_name}"));
        if p.exists() {
            if let Ok(mut pon_pkg) = UciPackage::load(root, pkg_name) {
                let target_ref = pon_pkg
                    .section_by_name("main")
                    .map(|_| "main".to_string())
                    .or_else(|| {
                        pon_pkg.sections().first().map(|s| {
                            s.name()
                                .filter(|n| !n.is_empty())
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("@{}[0]", s.stype()))
                        })
                    });
                if let Some(sref) = target_ref {
                    pon_pkg.set(
                        &sref,
                        "rogue_check_enabled",
                        if cfg.rogue_check_enabled { "1" } else { "0" },
                    );
                    let pon_rendered = pon_pkg.render();
                    if validate_uci_strict(&pon_rendered).is_ok() {
                        let _ = write_atomic_mode(&p, pon_rendered.as_bytes(), 0o600);
                    }
                }
            }
            break;
        }
    }
    Ok(())
}

fn read_sys_bool_opt(path: &Path) -> Option<bool> {
    read_sys_str(path).and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    })
}

fn read_sys_f64_opt(path: &Path) -> Option<f64> {
    read_sys_str(path)
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
}

fn find_pon_sysfs_dir(sysroot: Option<&Path>) -> Option<PathBuf> {
    for rel in ["/sys/class/pon/pon0", "/sys/class/pon"] {
        let p = resolve_in_sysroot(sysroot, rel);
        if p.is_dir()
            && (p.join("los").exists()
                || p.join("lof").exists()
                || p.join("rx_dbm").exists()
                || p.join("tx_dbm").exists()
                || p.join("temp_c").exists()
                || p.join("rogue_tx").exists()
                || p.join("tx_fault").exists()
                || p.join("bias_ma").exists()
                || p.join("tx_laser").exists()
                || p.join("rogue_check").exists())
        {
            return Some(p);
        }
    }
    None
}

fn probe_pon_optical_reading(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> (PonOpticalReading, bool) {
    let mut reading = PonOpticalReading::default();
    let pon_sysfs_dir = find_pon_sysfs_dir(sysroot);
    let sysfs_rogue_knob = ROGUE_CHECK_KNOBS.iter()
        .any(|path| resolve_in_sysroot(sysroot, path).exists());

    let hw_present = (board.has_pon && has_pon_hardware_node(sysroot)) || pon_sysfs_dir.is_some();
    reading.present = hw_present;

    if hw_present {
        if let Some(detail) = fetch_pon_detail(sysroot) {
            reading.source = "zte_pon_live".to_string();
            reading.o_state = detail.o_state;
            reading.los = detail.los;
            reading.tx_laser = detail.tx_laser;
            reading.pll_lock = detail.pll_lock;
            reading.sync_lock = detail.sync_lock;
            reading.rx_dbm = detail.rx_dbm;
            reading.tx_dbm = detail.tx_dbm;
            reading.temp_c = detail.temp_c;
            reading.bias_ma = detail.bias_ma;
            reading.voltage_v = detail.voltage_v;
        }
    }

    // Merge `/sys/class/pon` (takes precedence for explicit sysfs optical/alarm pins)
    if let Some(ref dir) = pon_sysfs_dir {
        if reading.source.is_empty() {
            reading.source = "sysfs_pon".to_string();
        }
        if let Some(v) = read_sys_bool_opt(&dir.join("los")) {
            reading.los = Some(v);
        }
        if let Some(v) = read_sys_bool_opt(&dir.join("lof")) {
            reading.lof = Some(v);
        }
        if let Some(v) = read_sys_bool_opt(&dir.join("tx_fault")) {
            reading.tx_fault = Some(v);
        }
        if let Some(v) = read_sys_bool_opt(&dir.join("rogue_tx")) {
            reading.rogue_tx = Some(v);
        }
        if let Some(v) = read_sys_bool_opt(&dir.join("tx_laser")) {
            reading.tx_laser = Some(v);
        }
        if let Some(v) = read_sys_f64_opt(&dir.join("rx_dbm")) {
            reading.rx_dbm = Some(v);
        }
        if let Some(v) = read_sys_f64_opt(&dir.join("tx_dbm")) {
            reading.tx_dbm = Some(v);
        }
        if let Some(v) = read_sys_f64_opt(&dir.join("temp_c")) {
            reading.temp_c = Some(v);
        }
        if let Some(v) = read_sys_f64_opt(&dir.join("bias_ma")) {
            reading.bias_ma = Some(v);
        }
        if let Some(v) = read_sys_f64_opt(&dir.join("voltage_v")) {
            reading.voltage_v = Some(v);
        }
        if let Some(st) = read_sys_str(&dir.join("o_state")) {
            if !st.is_empty() {
                reading.o_state = st;
            }
        }
    }

    // Merge `/tmp/zte_pon_status.json` fallback if present
    let status_json_path = resolve_in_sysroot(sysroot, "/tmp/zte_pon_status.json");
    if let Ok(raw) = fs::read_to_string(&status_json_path) {
        if let Ok(j) = JsonValue::parse(&raw) {
            if reading.source.is_empty() {
                reading.source = "zte_pon_status".to_string();
            }
            if reading.o_state.is_empty() {
                if let Some(s) = j.get_str("o_state") {
                    reading.o_state = s.to_string();
                }
            }
            if reading.los.is_none() {
                reading.los = j.get_bool("los");
            }
            if reading.lof.is_none() {
                reading.lof = j.get_bool("lof");
            }
            if reading.rogue_tx.is_none() {
                reading.rogue_tx = j.get_bool("rogue_tx");
            }
            if reading.tx_fault.is_none() {
                reading.tx_fault = j.get_bool("tx_fault");
            }
            if reading.tx_laser.is_none() {
                reading.tx_laser = j.get_bool("tx_laser");
            }
            if reading.rx_dbm.is_none() {
                reading.rx_dbm = j.get_f64("rx_dbm");
            }
            if reading.tx_dbm.is_none() {
                reading.tx_dbm = j.get_f64("tx_dbm");
            }
            if reading.temp_c.is_none() {
                reading.temp_c = j.get_f64("temp_c");
            }
            if reading.bias_ma.is_none() {
                reading.bias_ma = j.get_f64("bias_ma");
            }
            if reading.voltage_v.is_none() {
                reading.voltage_v = j.get_f64("voltage_v");
            }
        }
    }

    if reading.o_state.is_empty() {
        reading.o_state = if reading.present {
            "UNKNOWN".to_string()
        } else {
            "NOT_PRESENT".to_string()
        };
    }

    (reading, sysfs_rogue_knob)
}

fn has_rogue_metrics(reading: &PonOpticalReading) -> bool {
    reading.tx_dbm.is_some() && reading.bias_ma.is_some() && reading.tx_laser.is_some()
}

fn evaluate_active_pon_alarms(
    reading: &PonOpticalReading,
    cfg: &PonGuardConfig,
    now_sec: u64,
) -> (Vec<PonAlarmEntry>, &'static str) {
    if !reading.present {
        return (Vec::new(), "unavailable");
    }
    let src = if reading.source.is_empty() {
        "live_pon".to_string()
    } else {
        reading.source.clone()
    };
    let mut active = Vec::new();
    let mk = |code: &str, severity: &str, message: String| PonAlarmEntry {
        ts_sec: now_sec,
        code: code.to_string(),
        severity: severity.to_string(),
        source: src.clone(),
        active: true,
        message,
        rx_dbm: reading.rx_dbm,
        tx_dbm: reading.tx_dbm,
        temp_c: reading.temp_c,
        bias_ma: reading.bias_ma,
    };

    if reading.los == Some(true) {
        active.push(mk(
            "LOS",
            "critical",
            "光信号丢失 (LOS)：请检查光纤跳线、分光器与光口法兰连接".to_string(),
        ));
    }

    let inferred_lof = reading.lof == Some(true)
        || (reading.los == Some(false)
            && reading.sync_lock == Some(false)
            && reading.pll_lock == Some(true));
    if inferred_lof {
        active.push(mk(
            "LOF",
            "critical",
            "光帧失步告警 (LOF)：已检测到光信号但下行 PON 帧未锁定".to_string(),
        ));
    }

    if let Some(temp) = reading.temp_c {
        if temp >= cfg.high_temp_c {
            let sev = if temp >= cfg.high_temp_c + 10.0 {
                "critical"
            } else {
                "warning"
            };
            active.push(mk(
                "HIGH_TEMP",
                sev,
                format!(
                    "光模块温度过高 ({temp:.1} °C ≥ 阈值 {:.1} °C)",
                    cfg.high_temp_c
                ),
            ));
        }
    }

    if reading.los != Some(true) {
        if let Some(rx) = reading.rx_dbm {
            if rx <= cfg.low_rx_dbm {
                let sev = if rx <= cfg.low_rx_dbm - 2.0 {
                    "critical"
                } else {
                    "warning"
                };
                active.push(mk(
                    "LOW_RX",
                    sev,
                    format!(
                        "接收光功率过低 ({rx:.2} dBm ≤ 阈值 {:.1} dBm)",
                        cfg.low_rx_dbm
                    ),
                ));
            }
        }
    }

    let rogue_status = if !cfg.rogue_check_enabled {
        "disabled"
    } else {
        let actively_emitting = reading.tx_dbm.is_some_and(|tx| tx > -5.0)
            || (reading.tx_dbm.is_none() && reading.bias_ma.is_some_and(|b| b > 5.0));
        let ungranted_tx = reading.tx_laser == Some(true)
            && actively_emitting
            && (reading.los == Some(true)
                || matches!(reading.o_state.as_str(), "O1" | "O2"));
        let over_tx = reading.tx_dbm.is_some_and(|tx| tx > cfg.high_tx_dbm);
        let over_bias = reading.bias_ma.is_some_and(|b| b > cfg.high_bias_ma);
        let hw_rogue = reading.rogue_tx == Some(true) || reading.tx_fault == Some(true);

        if hw_rogue || ungranted_tx || over_tx || over_bias {
            let mut reasons = Vec::new();
            if hw_rogue {
                reasons.push("光模块硬件检测到异常长发光/发射故障".to_string());
            }
            if ungranted_tx {
                reasons.push(format!(
                    "未完成局端测距注册 ({}) 期间激光器持续开启",
                    reading.o_state
                ));
            }
            if over_tx {
                if let Some(tx) = reading.tx_dbm {
                    reasons.push(format!("发射功率超限 ({tx:.2} > {:.1} dBm)", cfg.high_tx_dbm));
                }
            }
            if over_bias {
                if let Some(b) = reading.bias_ma {
                    reasons.push(format!(
                        "激光偏置电流异常 ({b:.1} > {:.1} mA)",
                        cfg.high_bias_ma
                    ));
                }
            }
            active.push(mk(
                "ROGUE_TX",
                "critical",
                format!("长发光 (Rogue-ONT) 异常：{}", reasons.join("；")),
            ));
            "rogue_detected"
        } else if !has_rogue_metrics(reading) {
            "insufficient_data"
        } else {
            "normal"
        }
    };

    (active, rogue_status)
}

fn serialize_pon_alarm_line(e: &PonAlarmEntry) -> String {
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_u64("ts_sec", e.ts_sec);
    w.kv_str("code", &e.code);
    w.kv_str("severity", &e.severity);
    w.kv_str("source", &e.source);
    w.kv_bool("active", e.active);
    w.kv_str("message", &e.message);
    match e.rx_dbm {
        Some(v) => w.kv_f64("rx_dbm", v, 2),
        None => w.kv_null("rx_dbm"),
    }
    match e.tx_dbm {
        Some(v) => w.kv_f64("tx_dbm", v, 2),
        None => w.kv_null("tx_dbm"),
    }
    match e.temp_c {
        Some(v) => w.kv_f64("temp_c", v, 1),
        None => w.kv_null("temp_c"),
    }
    match e.bias_ma {
        Some(v) => w.kv_f64("bias_ma", v, 1),
        None => w.kv_null("bias_ma"),
    }
    w.end_obj();
    w.into_string()
}

fn parse_pon_alarm_line(line: &str) -> Option<PonAlarmEntry> {
    let j = JsonValue::parse(line.trim()).ok()?;
    let code = j.get_str("code")?.trim().to_string();
    if code.is_empty() {
        return None;
    }
    Some(PonAlarmEntry {
        ts_sec: j.get_u64("ts_sec").unwrap_or(0),
        code,
        severity: j.get_str("severity").unwrap_or("info").to_string(),
        source: j.get_str("source").unwrap_or("live_pon").to_string(),
        active: j.get_bool("active").unwrap_or(true),
        message: j.get_str("message").unwrap_or("").to_string(),
        rx_dbm: j.get_f64("rx_dbm"),
        tx_dbm: j.get_f64("tx_dbm"),
        temp_c: j.get_f64("temp_c"),
        bias_ma: j.get_f64("bias_ma"),
    })
}

/// Read bounded JSONL alarm ring log (oldest -> newest).
pub fn read_pon_alarm_ring(sysroot: Option<&Path>) -> Vec<PonAlarmEntry> {
    let path = resolve_in_sysroot(sysroot, PON_ALARM_LOG_PATH);
    let Ok(bytes) = fs::read(&path) else {
        return Vec::new();
    };
    let slice = if bytes.len() > MAX_PON_ALARM_LOG_BYTES {
        &bytes[bytes.len() - MAX_PON_ALARM_LOG_BYTES..]
    } else {
        &bytes[..]
    };
    let text = String::from_utf8_lossy(slice);
    let mut entries: Vec<PonAlarmEntry> = text.lines().filter_map(parse_pon_alarm_line).collect();
    if entries.len() > MAX_PON_ALARM_ENTRIES {
        let drop_n = entries.len() - MAX_PON_ALARM_ENTRIES;
        entries.drain(0..drop_n);
    }
    entries
}

fn write_pon_alarm_ring(sysroot: Option<&Path>, entries: &[PonAlarmEntry]) -> Result<(), String> {
    let start = entries.len().saturating_sub(MAX_PON_ALARM_ENTRIES);
    let mut out = String::new();
    for e in &entries[start..] {
        out.push_str(&serialize_pon_alarm_line(e));
        out.push('\n');
    }
    let path = resolve_in_sysroot(sysroot, PON_ALARM_LOG_PATH);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    write_atomic_mode(&path, out.as_bytes(), 0o644)
}

fn sync_pon_alarm_ring(
    sysroot: Option<&Path>,
    active_alarms: &[PonAlarmEntry],
    reading: &PonOpticalReading,
    now_sec: u64,
) -> Vec<PonAlarmEntry> {
    let mut ring = read_pon_alarm_ring(sysroot);
    if !reading.present {
        return ring;
    }

    let mut latest_by_code: BTreeMap<String, (bool, u64)> = BTreeMap::new();
    for e in &ring {
        latest_by_code.insert(e.code.clone(), (e.active, e.ts_sec));
    }

    let mut dirty = false;
    let active_codes: BTreeSet<&str> = active_alarms.iter().map(|a| a.code.as_str()).collect();

    for alarm in active_alarms {
        let should_append = match latest_by_code.get(&alarm.code) {
            None => true,
            Some((was_active, last_ts)) => {
                !*was_active || now_sec.saturating_sub(*last_ts) >= ALARM_DEDUP_WINDOW_SECS
            }
        };
        if should_append {
            ring.push(alarm.clone());
            dirty = true;
        }
    }

    // Record clean recovery transition for previously-active tracked codes
    for (code, (was_active, _)) in latest_by_code {
        if was_active
            && matches!(code.as_str(), "LOS" | "LOF" | "HIGH_TEMP" | "LOW_RX" | "ROGUE_TX")
            && (code != "ROGUE_TX" || has_rogue_metrics(reading))
            && !active_codes.contains(code.as_str())
        {
            ring.push(PonAlarmEntry {
                ts_sec: now_sec,
                code: code.clone(),
                severity: "info".to_string(),
                source: if reading.source.is_empty() {
                    "live_pon".to_string()
                } else {
                    reading.source.clone()
                },
                active: false,
                message: format!("告警 {code} 已恢复正常"),
                rx_dbm: reading.rx_dbm,
                tx_dbm: reading.tx_dbm,
                temp_c: reading.temp_c,
                bias_ma: reading.bias_ma,
            });
            dirty = true;
        }
    }

    if ring.len() > MAX_PON_ALARM_ENTRIES {
        let drop_n = ring.len() - MAX_PON_ALARM_ENTRIES;
        ring.drain(0..drop_n);
        dirty = true;
    }

    if dirty {
        let _ = write_pon_alarm_ring(sysroot, &ring);
    }
    ring
}

fn write_pon_alarm_entry_json(w: &mut JsonWriter, e: &PonAlarmEntry) {
    w.begin_obj();
    w.kv_u64("ts_sec", e.ts_sec);
    w.kv_str("code", &e.code);
    w.kv_str("severity", &e.severity);
    w.kv_str("source", &e.source);
    w.kv_bool("active", e.active);
    w.kv_str("message", &e.message);
    match e.rx_dbm {
        Some(v) => w.kv_f64("rx_dbm", v, 2),
        None => w.kv_null("rx_dbm"),
    }
    match e.tx_dbm {
        Some(v) => w.kv_f64("tx_dbm", v, 2),
        None => w.kv_null("tx_dbm"),
    }
    match e.temp_c {
        Some(v) => w.kv_f64("temp_c", v, 1),
        None => w.kv_null("temp_c"),
    }
    match e.bias_ma {
        Some(v) => w.kv_f64("bias_ma", v, 1),
        None => w.kv_null("bias_ma"),
    }
    w.end_obj();
}

#[allow(clippy::too_many_arguments)]
fn render_pon_alarms_json(
    board: &BoardCapabilities,
    cfg: &PonGuardConfig,
    reading: &PonOpticalReading,
    sysfs_rogue_knob: bool,
    rogue_status: &str,
    active_alarms: &[PonAlarmEntry],
    history_oldest_first: &[PonAlarmEntry],
    extra_msg: Option<&str>,
    cleared: Option<bool>,
    self_check_passed: Option<bool>,
    receipt: &crate::receipt::Receipt5D,
) -> String {
    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_bool("ok", true);
    write_board_header(&mut w, board);
    w.kv_bool("pon_hardware_present", reading.present);
    w.kv_bool("rogue_check_enabled", cfg.rogue_check_enabled);
    w.kv_str("rogue_status", rogue_status);
    w.kv_str("rogue_check_mode", if receipt.hw_programmed == HwProgrammed::True {
        "hardware"
    } else if sysfs_rogue_knob && receipt.hw_programmed == HwProgrammed::Unknown {
        "unknown"
    } else {
        "software"
    });

    w.key_obj("thresholds");
    w.kv_f64("high_temp_c", cfg.high_temp_c, 1);
    w.kv_f64("low_rx_dbm", cfg.low_rx_dbm, 1);
    w.kv_f64("high_tx_dbm", cfg.high_tx_dbm, 1);
    w.kv_f64("high_bias_ma", cfg.high_bias_ma, 1);
    w.end_obj();

    w.key_obj("optical");
    w.kv_str("source", &reading.source);
    w.kv_str("o_state", &reading.o_state);
    match reading.los {
        Some(v) => w.kv_bool("los", v),
        None => w.kv_null("los"),
    }
    match reading.lof {
        Some(v) => w.kv_bool("lof", v),
        None => w.kv_null("lof"),
    }
    match reading.tx_laser {
        Some(v) => w.kv_bool("tx_laser", v),
        None => w.kv_null("tx_laser"),
    }
    match reading.rx_dbm {
        Some(v) => w.kv_f64("rx_dbm", v, 2),
        None => w.kv_null("rx_dbm"),
    }
    match reading.tx_dbm {
        Some(v) => w.kv_f64("tx_dbm", v, 2),
        None => w.kv_null("tx_dbm"),
    }
    match reading.temp_c {
        Some(v) => w.kv_f64("temp_c", v, 1),
        None => w.kv_null("temp_c"),
    }
    match reading.bias_ma {
        Some(v) => w.kv_f64("bias_ma", v, 1),
        None => w.kv_null("bias_ma"),
    }
    match reading.voltage_v {
        Some(v) => w.kv_f64("voltage_v", v, 3),
        None => w.kv_null("voltage_v"),
    }
    w.end_obj();

    w.key_arr("active_alarms");
    for a in active_alarms {
        write_pon_alarm_entry_json(&mut w, a);
    }
    w.end_arr();

    // Emit history newest-first for immediate UI presentation
    w.key_arr("history");
    for h in history_oldest_first.iter().rev() {
        write_pon_alarm_entry_json(&mut w, h);
    }
    w.end_arr();
    w.kv_u64("history_count", history_oldest_first.len() as u64);
    w.kv_u64("history_cap", MAX_PON_ALARM_ENTRIES as u64);

    w.key_obj("capabilities");
    w.kv_bool("pon_present", reading.present);
    w.kv_bool(
        "ddm_available",
        reading.rx_dbm.is_some() || reading.tx_dbm.is_some() || reading.temp_c.is_some(),
    );
    w.kv_bool("sysfs_rogue_knob", sysfs_rogue_knob);
    w.end_obj();

    if let Some(m) = extra_msg {
        w.kv_str("message", m);
    }
    if let Some(c) = cleared {
        w.kv_bool("cleared", c);
    }
    if let Some(p) = self_check_passed {
        w.kv_bool("self_check_passed", p);
    }

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

/// `GET /api/wan/pon-alarms`
pub fn handle_wan_pon_alarms_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let _g = PON_ALARM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (cfg, cfg_exists) = load_pon_guard_config(sysroot);
    let (reading, sysfs_knob) = probe_pon_optical_reading(sysroot, board);
    let now_sec = realtime_sec();
    let (active, rogue_status) = evaluate_active_pon_alarms(&reading, &cfg, now_sec);
    let history = sync_pon_alarm_ring(sysroot, &active, &reading, now_sec);

    let receipt = build_read_receipt(
        board,
        reading.present || cfg_exists || !history.is_empty(),
        if sysfs_knob { HwProgrammed::Unknown } else { HwProgrammed::NotApplicable },
        format!(
            "PON rogue_check={} active_alarms={} history={}",
            cfg.rogue_check_enabled,
            active.len(),
            history.len()
        ),
    );
    HttpResponse::json(
        200,
        render_pon_alarms_json(
            board,
            &cfg,
            &reading,
            sysfs_knob,
            rogue_status,
            &active,
            &history,
            None,
            None,
            None,
            &receipt,
        ),
    )
}

/// `POST /api/wan/pon-alarms`
pub fn handle_wan_pon_alarms_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let _g = PON_ALARM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let (mut cfg, _) = load_pon_guard_config(sysroot);
    let (reading, sysfs_knob) = probe_pon_optical_reading(sysroot, board);
    let now_sec = realtime_sec();

    match action.as_str() {
        "clear" => {
            if let Err(e) = write_pon_alarm_ring(sysroot, &[]) {
                return HttpResponse::error_json(500, "IO_ERROR", &e, request_id);
            }
            let (active, rogue_status) = evaluate_active_pon_alarms(&reading, &cfg, now_sec);
            let receipt = build_write_receipt(
                board,
                HwProgrammed::NotApplicable,
                "PON alarm history cleared",
            );
            HttpResponse::json(
                200,
                render_pon_alarms_json(
                    board,
                    &cfg,
                    &reading,
                    sysfs_knob,
                    rogue_status,
                    &active,
                    &[],
                    Some("PON 历史告警记录已清空"),
                    Some(true),
                    None,
                    &receipt,
                ),
            )
        }
        "self_check" => {
            let mut check_cfg = cfg.clone();
            check_cfg.rogue_check_enabled = true;
            let (active, rogue_status) = evaluate_active_pon_alarms(&reading, &check_cfg, now_sec);
            let passed = rogue_status == "normal";
            let history = sync_pon_alarm_ring(sysroot, &active, &reading, now_sec);
            let msg = if !reading.present {
                "当前设备未检出 PON 光模块，无法执行长发光自检"
            } else if rogue_status == "insufficient_data" {
                "发射光功率、偏置电流或激光状态缺失，自检数据不足"
            } else if passed {
                "长发光 (Rogue-ONT) 自检通过：发射光功率、偏置电流与激光状态正常"
            } else {
                "长发光自检发现异常发射信号，请立即检查光模块或关闭光口上联"
            };
            let receipt = build_read_receipt(
                board,
                matches!(rogue_status, "normal" | "rogue_detected"),
                HwProgrammed::NotApplicable,
                format!("PON rogue self-check completed (passed={passed})"),
            );
            HttpResponse::json(
                200,
                render_pon_alarms_json(
                    board,
                    &cfg,
                    &reading,
                    sysfs_knob,
                    rogue_status,
                    &active,
                    &history,
                    Some(msg),
                    None,
                    Some(passed),
                    &receipt,
                ),
            )
        }
        "set_rogue_check" | "save" | "" => {
            let Some(en) = extract_json_bool_flex(body, "rogue_check_enabled")
                .or_else(|| extract_json_bool_flex(body, "enabled"))
            else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "请提供 rogue_check_enabled (true/false) 或有效的 action (set_rogue_check / clear / self_check)",
                    request_id,
                );
            };
            cfg.rogue_check_enabled = en;

            if let Ok(parsed) = JsonValue::parse(body) {
                if let Some(v) = parsed.get_f64("high_temp_c") {
                    if !v.is_finite() || !(40.0..=110.0).contains(&v) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "high_temp_c 须在 40.0..=110.0 °C 范围内",
                            request_id,
                        );
                    }
                    cfg.high_temp_c = v;
                }
                if let Some(v) = parsed.get_f64("low_rx_dbm") {
                    if !v.is_finite() || !(-40.0..=-10.0).contains(&v) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "low_rx_dbm 须在 -40.0..=-10.0 dBm 范围内",
                            request_id,
                        );
                    }
                    cfg.low_rx_dbm = v;
                }
                if let Some(v) = parsed.get_f64("high_tx_dbm") {
                    if !v.is_finite() || !(0.0..=15.0).contains(&v) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "high_tx_dbm 须在 0.0..=15.0 dBm 范围内",
                            request_id,
                        );
                    }
                    cfg.high_tx_dbm = v;
                }
                if let Some(v) = parsed.get_f64("high_bias_ma") {
                    if !v.is_finite() || !(20.0..=150.0).contains(&v) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "high_bias_ma 须在 20.0..=150.0 mA 范围内",
                            request_id,
                        );
                    }
                    cfg.high_bias_ma = v;
                }
            }

            if let Err(e) = save_pon_guard_config(sysroot, &cfg) {
                return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, request_id);
            }

            // Write optional kernel sysfs rogue_check knob if exposed
            let mut hw_knob_written = false;
            for knob in ROGUE_CHECK_KNOBS {
                let p = resolve_in_sysroot(sysroot, knob);
                if p.exists()
                    && fs::write(&p, if en { "1\n" } else { "0\n" }).is_ok()
                    && read_sys_bool_opt(&p) == Some(en)
                {
                    hw_knob_written = true;
                    break;
                }
            }

            let (active, rogue_status) = evaluate_active_pon_alarms(&reading, &cfg, now_sec);
            let history = sync_pon_alarm_ring(sysroot, &active, &reading, now_sec);
            let receipt = build_write_receipt(
                board,
                if hw_knob_written {
                    HwProgrammed::True
                } else if sysfs_knob {
                    HwProgrammed::False
                } else {
                    HwProgrammed::NotApplicable
                },
                format!("PON rogue-ONT self-check set to {}", cfg.rogue_check_enabled),
            );
            HttpResponse::json(
                200,
                render_pon_alarms_json(
                    board,
                    &cfg,
                    &reading,
                    sysfs_knob || hw_knob_written,
                    rogue_status,
                    &active,
                    &history,
                    Some(if !hw_knob_written && sysfs_knob {
                        "硬件开关写入或回读失败，仅保存了软件检测设置"
                    } else if !hw_knob_written {
                        "设备未提供硬件开关，已保存软件检测设置"
                    } else if cfg.rogue_check_enabled {
                        "已开启长发光 (Rogue-ONT) 异常自检"
                    } else {
                        "已关闭长发光 (Rogue-ONT) 异常自检"
                    }),
                    None,
                    None,
                    &receipt,
                ),
            )
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "不支持的 action（仅支持 set_rogue_check、clear、self_check）",
            request_id,
        ),
    }
}

// ============================================================================
// 3. One-Click Single/Dual-Uplink Wizard (`GET/POST /api/wan/uplink-wizard`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UplinkMode {
    SinglePon,
    SingleLan,
    DualFailover,
    DualBalance,
}

impl UplinkMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "single_pon" => Some(Self::SinglePon),
            "single_lan" => Some(Self::SingleLan),
            "dual_failover" => Some(Self::DualFailover),
            "dual_balance" => Some(Self::DualBalance),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SinglePon => "single_pon",
            Self::SingleLan => "single_lan",
            Self::DualFailover => "dual_failover",
            Self::DualBalance => "dual_balance",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SinglePon => "单上行 · 光口 PON",
            Self::SingleLan => "单上行 · 网口 WAN",
            Self::DualFailover => "双上行 · PON + 网口主备",
            Self::DualBalance => "双上行 · PON + 网口分流",
        }
    }

    pub fn requires_pon(self) -> bool {
        !matches!(self, Self::SingleLan)
    }

    pub fn uses_lan_wan(self) -> bool {
        !matches!(self, Self::SinglePon)
    }
}

#[derive(Clone, Debug)]
struct UplinkWizardMeta {
    saved_pon_device: String,
    saved_pon_proto: String,
    lan_port: String,
}

#[derive(Clone, Debug)]
struct UplinkWizardState {
    mode: UplinkMode,
    wan_operating_mode: String, // "router" | "bridge"
    wan_device: String,
    wan_proto: String,
    wan2_enabled: bool,
    wan2_device: String,
    wan2_proto: String,
    lan_port: String,
    saved_pon_device: String,
    saved_pon_proto: String,
    mwan_enabled: bool,
    mwan_mode: String,
    mwan_backend: String,
    pon_weight: u64,
    lan_weight: u64,
    br_lan_ports: Vec<String>,
    candidate_lan_ports: Vec<String>,
    pon_supported: bool,
}

fn is_pon_dev_name(dev: &str) -> bool {
    let t = dev.trim();
    t == "pon" || t.starts_with("pon.") || t == "pon0" || t.starts_with("pon0.")
}

fn strip_vlan_suffix(dev: &str) -> &str {
    let t = dev.trim();
    if let Some((base, suf)) = t.rsplit_once('.') {
        if !base.is_empty() && !suf.is_empty() && suf.bytes().all(|b| b.is_ascii_digit()) {
            return base;
        }
    }
    t
}

fn bridge_vlan_port_base(tok: &str) -> &str {
    tok.split(':').next().unwrap_or(tok).trim()
}

fn is_valid_wan_proto(proto: &str) -> bool {
    matches!(proto.trim(), "pppoe" | "dhcp" | "static")
}

fn load_uplink_meta(sysroot: Option<&Path>) -> UplinkWizardMeta {
    let mut meta = UplinkWizardMeta {
        saved_pon_device: "pon".to_string(),
        saved_pon_proto: String::new(),
        lan_port: "lan1".to_string(),
    };
    if let Ok(pkg) = UciPackage::load_or_empty(root_or_slash(sysroot), UPLINK_WIZARD_UCI_PKG) {
        if let Some(sec) = pkg
            .section_by_name("main")
            .or_else(|| pkg.sections().first())
        {
            if let Some(dev) = sec.get("saved_pon_device").map(str::trim) {
                if !dev.is_empty() && is_pon_dev_name(dev) {
                    meta.saved_pon_device = dev.to_string();
                }
            }
            if let Some(proto) = sec.get("saved_pon_proto").map(str::trim) {
                if is_valid_wan_proto(proto) {
                    meta.saved_pon_proto = proto.to_string();
                }
            }
            if let Some(p) = sec.get("lan_port").map(str::trim) {
                if is_valid_port_ident(p) {
                    meta.lan_port = p.to_string();
                }
            }
        }
    }
    meta
}

fn resolve_saved_pon_proto(
    pkg: &UciPackage,
    meta: &UplinkWizardMeta,
    prev_wan_dev: &str,
) -> String {
    let wan = pkg.section_by_name("wan");
    let cur_proto = wan
        .and_then(|s| s.get("proto"))
        .map(str::trim)
        .unwrap_or("");
    let has_pppoe_user = wan
        .and_then(|s| s.get("username"))
        .is_some_and(|u| !u.trim().is_empty());

    if is_pon_dev_name(prev_wan_dev) {
        if is_valid_wan_proto(cur_proto) {
            return cur_proto.to_string();
        }
        return if has_pppoe_user {
            "pppoe".to_string()
        } else {
            "dhcp".to_string()
        };
    }

    if is_valid_wan_proto(&meta.saved_pon_proto) {
        return meta.saved_pon_proto.clone();
    }
    if has_pppoe_user {
        "pppoe".to_string()
    } else if is_valid_wan_proto(cur_proto) {
        cur_proto.to_string()
    } else {
        "dhcp".to_string()
    }
}

fn render_uplink_meta_uci(
    mode: UplinkMode,
    lan_port: &str,
    saved_pon_device: &str,
    saved_pon_proto: &str,
) -> String {
    let mut pkg = UciPackage::parse("");
    pkg.ensure_named_section("uplink", "main");
    pkg.set("main", "mode", mode.as_str());
    pkg.set("main", "lan_port", lan_port);
    pkg.set("main", "saved_pon_device", saved_pon_device);
    if is_valid_wan_proto(saved_pon_proto) {
        pkg.set("main", "saved_pon_proto", saved_pon_proto);
    }
    pkg.render()
}

fn load_mwan_json_state(sysroot: Option<&Path>) -> (bool, String, u64, u64, String) {
    let mwan_path = resolve_in_sysroot(sysroot, MWAN_ISP_REL_PATH);
    let backend = if resolve_in_sysroot(sysroot, "/etc/config/mwan3").exists() && !mwan_path.exists()
    {
        "mwan3".to_string()
    } else {
        "ferro_mwan_isp".to_string()
    };
    let Ok(raw) = fs::read_to_string(&mwan_path) else {
        return (false, "isp_routing".to_string(), 50, 50, backend);
    };
    let Ok(j) = JsonValue::parse(&raw) else {
        return (false, "isp_routing".to_string(), 50, 50, backend);
    };
    let enabled = j.get_bool("enabled").unwrap_or(false);
    let mode = j.get_str("mode").unwrap_or("isp_routing").to_string();
    let mut pon_w = 50u64;
    let mut lan_w = 50u64;
    if let Some(weights) = j.get_obj("weights") {
        for (k, v) in weights {
            if k == "wan" {
                if let Some(n) = v.as_u64().filter(|&n| (1..=100).contains(&n)) {
                    pon_w = n;
                }
            } else if k == "wan2" {
                if let Some(n) = v.as_u64().filter(|&n| (1..=100).contains(&n)) {
                    lan_w = n;
                }
            }
        }
    }
    (enabled, mode, pon_w, lan_w, backend)
}

fn find_br_lan_section_ref(pkg: &UciPackage) -> Option<String> {
    let mut dev_idx = 0usize;
    for sec in pkg.sections() {
        if sec.stype() == "device" {
            if sec.get("name") == Some("br-lan") {
                return Some(match sec.name() {
                    Some(n) if !n.is_empty() => n.to_string(),
                    _ => format!("@device[{dev_idx}]"),
                });
            }
            dev_idx += 1;
        }
    }
    None
}

fn read_br_lan_ports_from_pkg(pkg: &UciPackage) -> Vec<String> {
    let Some(sref) = find_br_lan_section_ref(pkg) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in pkg.get_list(&sref, "ports") {
        for tok in item.split_ascii_whitespace() {
            if !tok.is_empty() && !out.iter().any(|p| p == tok) {
                out.push(tok.to_string());
            }
        }
    }
    if out.is_empty() {
        if let Some(opt) = pkg.get(&sref, "ports") {
            for tok in opt.split_ascii_whitespace() {
                if !tok.is_empty() && !out.iter().any(|p| p == tok) {
                    out.push(tok.to_string());
                }
            }
        }
    }
    out
}

fn candidate_lan_ports_for_board(
    board: &BoardCapabilities,
    doc: &UciDocument,
    sysroot: Option<&Path>,
    current_lan_wan_port: Option<&str>,
) -> Vec<String> {
    let mut cands: Vec<String> = Vec::new();
    let occupied = ports_occupied_by_other_bridges(doc, &["br-lan"]);

    let pool: Vec<String> = if !board.lan_ifnames.is_empty() {
        board.lan_ifnames.iter().map(|s| (*s).to_string()).collect()
    } else {
        ALLOWED_BRIDGE_PORTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };

    for p in pool {
        if !is_valid_port_ident(&p) || is_pon_dev_name(&p) || p == "fttr0" {
            continue;
        }
        if occupied.contains_key(&p) {
            continue;
        }
        if current_lan_wan_port == Some(p.as_str())
            || is_port_available_for_wan_bridge(doc, sysroot, &p).is_ok()
        {
            if !cands.contains(&p) {
                cands.push(p);
            }
        }
    }
    if cands.is_empty() {
        for &p in &ALLOWED_BRIDGE_PORTS {
            if !occupied.contains_key(p) {
                cands.push(p.to_string());
            }
        }
    }
    cands
}

fn inspect_uplink_wizard_state(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> UplinkWizardState {
    let raw_net = fs::read_to_string(network_uci_path(sysroot)).unwrap_or_default();
    let doc = UciDocument::parse(&raw_net);
    let pkg = UciPackage::parse(&raw_net);
    let meta = load_uplink_meta(sysroot);
    let (mwan_enabled, mwan_mode, pon_weight, lan_weight, mwan_backend) =
        load_mwan_json_state(sysroot);

    let wan = pkg.section_by_name("wan");
    let wan_device = wan
        .and_then(|s| s.get("device").or_else(|| s.get("ifname")))
        .unwrap_or("pon")
        .trim()
        .to_string();
    let wan_proto = wan
        .and_then(|s| s.get("proto"))
        .unwrap_or("dhcp")
        .trim()
        .to_string();
    let wan_disabled = wan.is_some_and(|s| {
        is_truthy_str(s.get("disabled")) || s.get("auto").map(str::trim) == Some("0")
    });

    let wan2 = pkg.section_by_name("wan2");
    let wan2_device = wan2
        .and_then(|s| s.get("device").or_else(|| s.get("ifname")))
        .unwrap_or("")
        .trim()
        .to_string();
    let wan2_proto = wan2
        .and_then(|s| s.get("proto"))
        .unwrap_or("dhcp")
        .trim()
        .to_string();
    let wan2_enabled = wan2.is_some_and(|s| {
        !is_truthy_str(s.get("disabled"))
            && s.get("auto").map(str::trim) != Some("0")
            && s.get("proto").map(str::trim) != Some("none")
            && !wan2_device.is_empty()
    });

    let wan_bridge_active = pkg.section_by_name("wan_bridge").is_some_and(|s| {
        !is_truthy_str(s.get("disabled")) && s.get("auto").map(str::trim) != Some("0")
    });

    let wan_is_pon = !wan_disabled && is_pon_dev_name(&wan_device);
    let wan_is_lan = !wan_disabled && !wan_device.is_empty() && !is_pon_dev_name(&wan_device);
    let wan2_is_lan = wan2_enabled && !is_pon_dev_name(&wan2_device);

    let mode = if wan_is_pon && wan2_is_lan {
        if mwan_enabled && mwan_mode == "weighted_balance" {
            UplinkMode::DualBalance
        } else {
            UplinkMode::DualFailover
        }
    } else if wan_is_lan && !wan_is_pon {
        UplinkMode::SingleLan
    } else if !board.has_pon && !has_pon_hardware_node(sysroot) {
        UplinkMode::SingleLan
    } else {
        UplinkMode::SinglePon
    };

    let current_lan_port = if wan2_is_lan {
        strip_vlan_suffix(&wan2_device).to_string()
    } else if wan_is_lan {
        strip_vlan_suffix(&wan_device).to_string()
    } else {
        meta.lan_port.clone()
    };

    let saved_pon_device = if is_pon_dev_name(&wan_device) {
        wan_device.clone()
    } else {
        meta.saved_pon_device.clone()
    };
    let saved_pon_proto = resolve_saved_pon_proto(&pkg, &meta, &wan_device);

    let br_lan_ports = read_br_lan_ports_from_pkg(&pkg);
    let candidate_lan_ports =
        candidate_lan_ports_for_board(board, &doc, sysroot, Some(current_lan_port.as_str()));
    let pon_supported = board.has_pon || has_pon_hardware_node(sysroot);

    UplinkWizardState {
        mode,
        wan_operating_mode: if wan_bridge_active {
            "bridge".to_string()
        } else {
            "router".to_string()
        },
        wan_device,
        wan_proto,
        wan2_enabled: wan2_is_lan,
        wan2_device,
        wan2_proto,
        lan_port: current_lan_port,
        saved_pon_device,
        saved_pon_proto,
        mwan_enabled,
        mwan_mode,
        mwan_backend,
        pon_weight,
        lan_weight,
        br_lan_ports,
        candidate_lan_ports,
        pon_supported,
    }
}

/// Check if `port` is bound to any active non-wizard L3 interface (e.g. `guest`, `dmz`, `wan3`).
fn find_other_l3_iface_using_port(doc: &UciDocument, port: &str) -> Option<String> {
    for sec in &doc.sections {
        if sec.stype != "interface" {
            continue;
        }
        let Some(name) = sec.name.as_deref() else {
            continue;
        };
        if matches!(name, "lan" | "loopback" | "wan" | "wan2" | "wan6") {
            continue;
        }
        if is_truthy_str(sec.get_option("disabled"))
            || sec.get_option("auto").map(str::trim) == Some("0")
            || sec.get_option("proto").map(str::trim) == Some("none")
        {
            continue;
        }
        let devs = sec.get_list("device");
        let list = if devs.is_empty() { sec.get_list("ifname") } else { devs };
        for d in list {
            if strip_vlan_suffix(&d) == port {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn is_port_in_iptv_config(sysroot: Option<&Path>, port: &str) -> bool {
    parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_iptv"))
        .iter()
        .filter(|s| s.name == "main")
        .any(|sec| {
            sec.lists
                .get("_pulled_ports")
                .is_some_and(|l| l.iter().any(|p| bridge_vlan_port_base(p) == port))
                || sec.opt("_pulled_ports").is_some_and(|o| {
                    o.split_ascii_whitespace()
                        .any(|p| bridge_vlan_port_base(p) == port)
                })
        })
}

/// Synchronize `config bridge-vlan` entries belonging to `br-lan` whenever ports are detached
/// from or returned to `br-lan` under `vlan_filtering='1'` (or existing `bridge-vlan` tables).
fn sync_br_lan_bridge_vlans(
    pkg: &mut UciPackage,
    detached_ports: &[String],
    returned_ports: &[String],
) {
    let br_lan_vf = find_br_lan_section_ref(pkg)
        .and_then(|sref| pkg.get(&sref, "vlan_filtering"))
        .is_some_and(|v| is_truthy_str(Some(v)));

    let lan_dev = pkg
        .section_by_name("lan")
        .and_then(|s| s.get("device").or_else(|| s.get("ifname")))
        .unwrap_or("br-lan")
        .trim()
        .to_string();
    let mgmt_vid = lan_dev
        .strip_prefix("br-lan.")
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_string);

    let mut br_vlan_refs: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut bv_idx = 0usize;
    for sec in pkg.sections() {
        if sec.stype() != "bridge-vlan" {
            continue;
        }
        let sref = match sec.name() {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => format!("@bridge-vlan[{bv_idx}]"),
        };
        bv_idx += 1;
        if sec.get("device").map(str::trim) != Some("br-lan") {
            continue;
        }
        let vid = sec.get("vlan").map(str::trim).unwrap_or("").to_string();
        let mut ports = Vec::new();
        for item in sec.get_list("ports") {
            for tok in item.split_ascii_whitespace() {
                if !tok.is_empty() {
                    ports.push(tok.to_string());
                }
            }
        }
        if ports.is_empty() {
            if let Some(opt) = sec.get("ports") {
                for tok in opt.split_ascii_whitespace() {
                    if !tok.is_empty() {
                        ports.push(tok.to_string());
                    }
                }
            }
        }
        br_vlan_refs.push((sref, vid, ports));
    }

    if br_vlan_refs.is_empty() && !br_lan_vf {
        return;
    }

    let mgmt_target_idx = if let Some(ref vid) = mgmt_vid {
        br_vlan_refs.iter().position(|(_, v, _)| v == vid)
    } else {
        br_vlan_refs
            .iter()
            .position(|(_, v, _)| v == "1")
            .or_else(|| (!br_vlan_refs.is_empty()).then_some(0))
    };

    for (idx, (sref, _vid, mut ports)) in br_vlan_refs.into_iter().enumerate() {
        let orig = ports.clone();
        if !detached_ports.is_empty() {
            ports.retain(|tok| {
                let base = bridge_vlan_port_base(tok);
                !detached_ports.iter().any(|dp| dp == base)
            });
        }
        if Some(idx) == mgmt_target_idx {
            for rp in returned_ports {
                if !ports.iter().any(|tok| bridge_vlan_port_base(tok) == rp) {
                    ports.push(format!("{rp}:u*"));
                }
            }
        }
        if ports != orig {
            if ports.is_empty() {
                pkg.delete_option(&sref, "ports");
            } else {
                let refs: Vec<&str> = ports.iter().map(String::as_str).collect();
                pkg.set_list(&sref, "ports", &refs);
            }
        }
    }
}

fn schedule_uplink_post_reload(fw_changed: bool) {
    let _ = thread::Builder::new()
        .name("ferro-uplink-post".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            // Wait for `schedule_live_network_reload` (500ms delay) to run first, then sync firewall & mwan.
            thread::sleep(Duration::from_millis(1500));
            if fw_changed && Path::new("/etc/init.d/firewall").exists() {
                let _ = run_cmd_capture_timeout("/etc/init.d/firewall", &["reload"], 8_000);
            }
            crate::mwan_isp::restore_on_boot(None);
        });
}

fn insert_port_ordered_lan(ports: &mut Vec<String>, port: &str, board: &BoardCapabilities) {
    if ports.iter().any(|p| p == port) {
        return;
    }
    let order: &[&str] = if !board.lan_ifnames.is_empty() {
        board.lan_ifnames
    } else {
        &ALLOWED_BRIDGE_PORTS
    };
    if let Some(target_rank) = order.iter().position(|&p| p == port) {
        for (idx, existing) in ports.iter().enumerate() {
            if let Some(ex_rank) = order.iter().position(|&p| p == existing) {
                if ex_rank > target_rank {
                    ports.insert(idx, port.to_string());
                    return;
                }
            } else {
                ports.insert(idx, port.to_string());
                return;
            }
        }
    }
    ports.push(port.to_string());
}

fn build_updated_mwan_json(
    sysroot: Option<&Path>,
    enabled: bool,
    mode: &str,
    pon_weight: u64,
    lan_weight: u64,
) -> String {
    let mwan_path = resolve_in_sysroot(sysroot, MWAN_ISP_REL_PATH);
    let parsed = fs::read_to_string(&mwan_path)
        .ok()
        .and_then(|raw| JsonValue::parse(&raw).ok());

    let mut pairs = match parsed {
        Some(JsonValue::Object(p)) => p,
        _ => Vec::new(),
    };

    let set_kv = |pairs: &mut Vec<(String, JsonValue)>, key: &str, val: JsonValue| {
        if let Some(slot) = pairs.iter_mut().find(|(k, _)| k == key) {
            slot.1 = val;
        } else {
            pairs.push((key.to_string(), val));
        }
    };

    set_kv(&mut pairs, "enabled", JsonValue::Bool(enabled));
    set_kv(&mut pairs, "mode", JsonValue::Str(mode.to_string()));
    if !pairs.iter().any(|(k, _)| k == "sticky_hash") {
        set_kv(&mut pairs, "sticky_hash", JsonValue::Bool(true));
    }
    if !pairs.iter().any(|(k, _)| k == "hash_policy") {
        let sticky = pairs
            .iter()
            .find(|(k, _)| k == "sticky_hash")
            .and_then(|(_, v)| match v {
                JsonValue::Bool(b) => Some(*b),
                _ => None,
            })
            .unwrap_or(true);
        set_kv(
            &mut pairs,
            "hash_policy",
            JsonValue::Str(if sticky { "src_ip" } else { "tuple5" }.to_string()),
        );
    }
    if !pairs.iter().any(|(k, _)| k == "probe_interval_ms") {
        set_kv(&mut pairs, "probe_interval_ms", JsonValue::Uint(2000));
    }
    if !pairs.iter().any(|(k, _)| k == "slot_map") {
        set_kv(&mut pairs, "slot_map", JsonValue::Object(Vec::new()));
    }

    let mut weight_pairs = pairs
        .iter()
        .find(|(k, _)| k == "weights")
        .and_then(|(_, v)| v.as_obj())
        .map(|s| s.to_vec())
        .unwrap_or_default();
    set_kv(&mut weight_pairs, "wan", JsonValue::Uint(pon_weight));
    set_kv(&mut weight_pairs, "wan2", JsonValue::Uint(lan_weight));
    set_kv(&mut pairs, "weights", JsonValue::Object(weight_pairs));

    if !pairs.iter().any(|(k, _)| k == "isp_routes") {
        set_kv(
            &mut pairs,
            "isp_routes",
            JsonValue::Object(vec![
                ("ct".to_string(), JsonValue::Str(String::new())),
                ("cu".to_string(), JsonValue::Str(String::new())),
                ("cm".to_string(), JsonValue::Str(String::new())),
                ("cernet".to_string(), JsonValue::Str(String::new())),
            ]),
        );
    }
    if !pairs.iter().any(|(k, _)| k == "custom_routes") {
        set_kv(&mut pairs, "custom_routes", JsonValue::Array(Vec::new()));
    }

    JsonValue::Object(pairs).to_json_string()
}

fn ensure_wan2_in_firewall_wan_zone(sysroot: Option<&Path>) -> Result<Option<String>, String> {
    let fw_path = resolve_in_sysroot(sysroot, "/etc/config/firewall");
    if !fw_path.exists() {
        return Ok(None);
    }
    let mut pkg = UciPackage::load(root_or_slash(sysroot), "firewall")
        .map_err(|e| format!("读取 /etc/config/firewall 失败: {e}"))?;
    let mut target_ref: Option<String> = None;
    let mut existing_nets: Vec<String> = Vec::new();

    for (z_idx, sec) in pkg.sections_of_type("zone").into_iter().enumerate() {
        let zname = sec.get("name").or_else(|| sec.name()).unwrap_or("");
        if zname == "wan" {
            let zref = sec
                .name()
                .filter(|n| !n.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("@zone[{z_idx}]"));
            if let Some(opt_val) = sec.get("network") {
                for tok in opt_val.split_ascii_whitespace() {
                    if !tok.is_empty() && !existing_nets.iter().any(|x| x == tok) {
                        existing_nets.push(tok.to_string());
                    }
                }
            }
            for item in sec.get_list("network") {
                for tok in item.split_ascii_whitespace() {
                    if !tok.is_empty() && !existing_nets.iter().any(|x| x == tok) {
                        existing_nets.push(tok.to_string());
                    }
                }
            }
            target_ref = Some(zref);
            break;
        }
    }

    if let Some(zref) = target_ref {
        if !existing_nets.iter().any(|n| n == "wan2") {
            existing_nets.push("wan2".to_string());
            let refs: Vec<&str> = existing_nets.iter().map(String::as_str).collect();
            pkg.set_list(&zref, "network", &refs);
            if pkg.is_dirty() {
                return Ok(Some(pkg.render()));
            }
        }
    }
    Ok(None)
}

fn render_uplink_wizard_json(
    board: &BoardCapabilities,
    st: &UplinkWizardState,
    applied_live: Option<bool>,
    message: Option<&str>,
    tx_commit: Option<&TxCommitResult>,
    pending_tx: Option<&crate::wan_mode::NetTxStatus>,
    receipt: &crate::receipt::Receipt5D,
) -> String {
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    write_board_header(&mut w, board);
    w.kv_str("mode", st.mode.as_str());
    w.kv_str("mode_label", st.mode.label());
    w.kv_str("wan_operating_mode", &st.wan_operating_mode);
    w.kv_str("wan_device", &st.wan_device);
    w.kv_str("wan_proto", &st.wan_proto);
    w.kv_bool("wan2_enabled", st.wan2_enabled);
    w.kv_str("wan2_device", &st.wan2_device);
    w.kv_str("wan2_proto", &st.wan2_proto);
    w.kv_str("lan_port", &st.lan_port);
    w.kv_str("saved_pon_device", &st.saved_pon_device);
    w.kv_str("saved_pon_proto", &st.saved_pon_proto);
    w.kv_bool("mwan_enabled", st.mwan_enabled);
    w.kv_str("mwan_mode", &st.mwan_mode);
    w.kv_str("mwan_backend", &st.mwan_backend);
    w.kv_u64("pon_weight", st.pon_weight);
    w.kv_u64("lan_weight", st.lan_weight);

    w.key_arr("br_lan_ports");
    for p in &st.br_lan_ports {
        w.val_str(p);
    }
    w.end_arr();

    w.key_arr("candidate_lan_ports");
    for p in &st.candidate_lan_ports {
        w.val_str(p);
    }
    w.end_arr();

    w.key_arr("supported_modes");
    for m in [
        UplinkMode::SinglePon,
        UplinkMode::SingleLan,
        UplinkMode::DualFailover,
        UplinkMode::DualBalance,
    ] {
        let supported = !m.requires_pon() || st.pon_supported;
        w.begin_obj();
        w.kv_str("id", m.as_str());
        w.kv_str("label", m.label());
        w.kv_bool("supported", supported);
        w.kv_bool("active", m == st.mode);
        w.end_obj();
    }
    w.end_arr();

    w.key_obj("capabilities");
    w.kv_bool("pon_supported", st.pon_supported);
    w.kv_bool("dual_uplink_supported", st.pon_supported && !st.candidate_lan_ports.is_empty());
    w.kv_bool("lan_wan_supported", !st.candidate_lan_ports.is_empty());
    w.end_obj();

    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    if let Some(t) = tx_commit {
        t.to_json_fields(&mut w);
    }
    if let Some(pt) = pending_tx {
        w.key_obj("pending_tx");
        w.kv_str("tx_id", &pt.tx_id);
        w.kv_u64("deadline_sec", pt.deadline_sec);
        w.kv_u64("remaining_sec", pt.remaining_sec);
        w.kv_u64("rollback_timeout_s", DEFAULT_TX_TIMEOUT_SECS);
        w.end_obj();
    }

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

/// `GET /api/wan/uplink-wizard`
pub fn handle_wan_uplink_wizard_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let _g = lock_net_op();
    let st = inspect_uplink_wizard_state(sysroot, board);
    let pending = net_tx_status(sysroot);
    let net_exists = network_uci_path(sysroot).exists();
    let receipt = build_read_receipt(
        board,
        net_exists,
        HwProgrammed::NotApplicable,
        format!("uplink topology: {} (lan_port={})", st.mode.as_str(), st.lan_port),
    );
    HttpResponse::json(
        200,
        render_uplink_wizard_json(board, &st, None, None, None, pending.as_ref(), &receipt),
    )
}

/// `POST /api/wan/uplink-wizard`
pub fn handle_wan_uplink_wizard_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let _g = lock_net_op();
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    // Support direct tx confirm/rollback through the wizard endpoint too
    if matches!(action.as_str(), "confirm_tx" | "rollback_tx") {
        let req_tx = extract_json_string(body, "tx_id");
        let req_kind = extract_json_string(body, "tx_kind");
        let res = if action == "confirm_tx" {
            confirm_tx(sysroot, req_tx.as_deref(), req_kind.as_deref())
        } else {
            rollback_tx(sysroot, req_tx.as_deref(), req_kind.as_deref())
        };
        return match res {
            Ok(act) => {
                let mut w = JsonWriter::with_capacity(512);
                w.begin_obj();
                w.kv_bool("ok", true);
                write_board_header(&mut w, board);
                w.kv_str("action", &action);
                w.kv_str("tx_kind", &act.tx_kind);
                w.kv_str("tx_id", &act.tx_id);
                w.kv_str("net_tx_id", &act.tx_id);
                w.kv_str("phase", &act.phase);
                w.kv_str("state", &act.phase);
                w.kv_bool("pending", false);
                w.kv_bool("confirmed", action == "confirm_tx");
                w.kv_bool("rolled_back", action == "rollback_tx");
                w.end_obj();
                HttpResponse::json(200, w.into_string())
            }
            Err(err) => err.to_http_response(request_id),
        };
    }

    let raw_mode = extract_json_string(body, "mode").unwrap_or_default();
    let Some(target_mode) = UplinkMode::parse(&raw_mode) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "mode 须为 single_pon、single_lan、dual_failover 或 dual_balance",
            request_id,
        );
    };

    let cur_state = inspect_uplink_wizard_state(sysroot, board);
    if target_mode.requires_pon() && !cur_state.pon_supported {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "当前设备无内置 PON 光口硬件，仅支持单网口上行 (single_lan)",
            request_id,
        );
    }
    if target_mode.requires_pon() && cur_state.wan_operating_mode == "bridge" {
        return HttpResponse::error_json(
            409,
            "BRIDGE_MODE_ACTIVE",
            "当前光口正处于光猫桥接模式 (wan_bridge)，请先切回路由模式后再调整 PON 上行拓扑",
            request_id,
        );
    }

    let req_lan_port = extract_json_string(body, "lan_port")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cur_state.lan_port.clone());

    let lan_proto = extract_json_string(body, "lan_proto")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    if let Some(ref proto) = lan_proto {
        if !matches!(proto.as_str(), "dhcp" | "pppoe") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "lan_proto 仅支持 dhcp 或 pppoe",
                request_id,
            );
        }
    }

    let pon_weight = extract_json_u64_flex(body, "pon_weight").unwrap_or(cur_state.pon_weight);
    let lan_weight = extract_json_u64_flex(body, "lan_weight").unwrap_or(cur_state.lan_weight);
    if !(1..=100).contains(&pon_weight) || !(1..=100).contains(&lan_weight) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "分流权重 pon_weight / lan_weight 须在 1..=100 范围内",
            request_id,
        );
    }

    let net_path = network_uci_path(sysroot);
    let raw_net = match fs::read_to_string(&net_path) {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("读取 {} 失败: {e}", net_path.display()),
                request_id,
            );
        }
    };
    if let Err(e) = validate_uci_strict(&raw_net) {
        return HttpResponse::error_json(
            500,
            "UCI_READ_ERROR",
            &format!("现有 /etc/config/network 语法无效: {e}"),
            request_id,
        );
    }
    let orig_doc = match UciDocument::parse_strict(&raw_net) {
        Ok(d) => d,
        Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
    };

    let mut net_pkg = UciPackage::parse(&raw_net);
    let meta = load_uplink_meta(sysroot);
    let br_lan_ref = find_br_lan_section_ref(&net_pkg);
    let mut br_lan_ports = read_br_lan_ports_from_pkg(&net_pkg);

    let prev_wan_dev = net_pkg
        .section_by_name("wan")
        .and_then(|s| s.get("device").or_else(|| s.get("ifname")))
        .unwrap_or("pon")
        .trim()
        .to_string();
    let prev_wan_disabled = net_pkg.section_by_name("wan").is_some_and(|s| {
        is_truthy_str(s.get("disabled")) || s.get("auto").map(str::trim) == Some("0")
    });
    let prev_wan2_dev = net_pkg
        .section_by_name("wan2")
        .and_then(|s| s.get("device").or_else(|| s.get("ifname")))
        .unwrap_or("")
        .trim()
        .to_string();
    let prev_wan2_active = net_pkg.section_by_name("wan2").is_some_and(|s| {
        !is_truthy_str(s.get("disabled"))
            && s.get("auto").map(str::trim) != Some("0")
            && s.get("proto").map(str::trim) != Some("none")
            && !prev_wan2_dev.is_empty()
    });

    if target_mode.uses_lan_wan() {
        if !is_valid_port_ident(&req_lan_port) || is_pon_dev_name(&req_lan_port) || req_lan_port == "fttr0" {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "lan_port 必须为有效的物理电口（如 lan1..lan5）",
                request_id,
            );
        }
        let occupied = ports_occupied_by_other_bridges(&orig_doc, &["br-lan"]);
        if let Some(owner) = occupied.get(&req_lan_port) {
            return HttpResponse::error_json(
                409,
                "PORT_CONFLICT",
                &format!("网口 {req_lan_port} 当前已被 {owner} 占用，请先解除占用或选择其他网口"),
                request_id,
            );
        }
        if is_port_in_iptv_config(sysroot, &req_lan_port) {
            return HttpResponse::error_json(
                409,
                "PROTECTED_PORT",
                &format!("端口 '{req_lan_port}' 已被 IPTV 业务占用"),
                request_id,
            );
        }
        if let Some(other_iface) = find_other_l3_iface_using_port(&orig_doc, &req_lan_port) {
            return HttpResponse::error_json(
                409,
                "PORT_IN_USE",
                &format!("网口 {req_lan_port} 当前正被接口 '{other_iface}' 占用，禁止直接划作上行口"),
                request_id,
            );
        }
        let owned_by_wizard_wan = (!prev_wan_disabled
            && !is_pon_dev_name(&prev_wan_dev)
            && strip_vlan_suffix(&prev_wan_dev) == req_lan_port)
            || (prev_wan2_active
                && !is_pon_dev_name(&prev_wan2_dev)
                && strip_vlan_suffix(&prev_wan2_dev) == req_lan_port);
        if !owned_by_wizard_wan {
            if let Err((status, code, msg)) =
                is_port_available_for_wan_bridge(&orig_doc, sysroot, &req_lan_port)
            {
                return HttpResponse::error_json(status, code, &msg, request_id);
            }
        }
        let allowed_pool: Vec<&str> = if !board.lan_ifnames.is_empty() {
            board.lan_ifnames.to_vec()
        } else {
            ALLOWED_BRIDGE_PORTS.to_vec()
        };
        if !allowed_pool.contains(&req_lan_port.as_str()) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!(
                    "网口 {req_lan_port} 不在当前板卡可用物理 LAN 口列表中 ({})",
                    allowed_pool.join(", ")
                ),
                request_id,
            );
        }
    }

    let saved_pon_device = if is_pon_dev_name(&prev_wan_dev) {
        prev_wan_dev.clone()
    } else {
        cur_state.saved_pon_device.clone()
    };
    let saved_pon_proto = resolve_saved_pon_proto(&net_pkg, &meta, &prev_wan_dev);

    let mut detached_lan_ports: Vec<String> = Vec::new();
    let mut returned_lan_ports: Vec<String> = Vec::new();

    // Helper: return previously detached LAN WAN port back to br-lan if no longer used as WAN.
    let mut return_port_to_br_lan = |port: &str, ports: &mut Vec<String>| {
        let base = strip_vlan_suffix(port);
        let allowed_pool: Vec<&str> = if !board.lan_ifnames.is_empty() {
            board.lan_ifnames.to_vec()
        } else {
            ALLOWED_BRIDGE_PORTS.to_vec()
        };
        if allowed_pool.contains(&base) {
            insert_port_ordered_lan(ports, base, board);
            if !returned_lan_ports.iter().any(|p| p == base) {
                returned_lan_ports.push(base.to_string());
            }
        }
    };

    match target_mode {
        UplinkMode::SinglePon => {
            net_pkg.ensure_named_section("interface", "wan");
            net_pkg.set("wan", "device", &saved_pon_device);
            net_pkg.set("wan", "proto", &saved_pon_proto);
            net_pkg.set("wan", "auto", "1");
            net_pkg.delete_option("wan", "disabled");
            net_pkg.set("wan", "metric", "10");

            if !prev_wan_dev.is_empty() && !is_pon_dev_name(&prev_wan_dev) {
                return_port_to_br_lan(&prev_wan_dev, &mut br_lan_ports);
            }
            if net_pkg.section_by_name("wan2").is_some() {
                net_pkg.set("wan2", "auto", "0");
                net_pkg.set("wan2", "disabled", "1");
                if !prev_wan2_dev.is_empty() && !is_pon_dev_name(&prev_wan2_dev) {
                    return_port_to_br_lan(&prev_wan2_dev, &mut br_lan_ports);
                }
            }
        }
        UplinkMode::SingleLan => {
            // Return any previously different LAN WAN port back to br-lan first
            if !prev_wan_dev.is_empty()
                && !is_pon_dev_name(&prev_wan_dev)
                && strip_vlan_suffix(&prev_wan_dev) != req_lan_port
            {
                return_port_to_br_lan(&prev_wan_dev, &mut br_lan_ports);
            }
            if !prev_wan2_dev.is_empty()
                && !is_pon_dev_name(&prev_wan2_dev)
                && strip_vlan_suffix(&prev_wan2_dev) != req_lan_port
            {
                return_port_to_br_lan(&prev_wan2_dev, &mut br_lan_ports);
            }

            // Detach selected Ethernet WAN port from br-lan (verify br-lan retains >= 1 port!)
            br_lan_ports.retain(|p| p != &req_lan_port);
            detached_lan_ports.push(req_lan_port.clone());
            if br_lan_ref.is_some() && br_lan_ports.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "BRIDGE_WOULD_BE_EMPTY",
                    "无法移除最后一个管理桥 br-lan 网口，以防管理后台失联",
                    request_id,
                );
            }

            net_pkg.ensure_named_section("interface", "wan");
            net_pkg.set("wan", "device", &req_lan_port);
            if let Some(ref proto) = lan_proto {
                net_pkg.set("wan", "proto", proto);
            } else if net_pkg
                .get("wan", "proto")
                .is_none_or(|p| p.is_empty() || p == "none")
            {
                net_pkg.set("wan", "proto", "dhcp");
            }
            net_pkg.set("wan", "auto", "1");
            net_pkg.delete_option("wan", "disabled");
            net_pkg.set("wan", "metric", "10");

            if net_pkg.section_by_name("wan2").is_some() {
                net_pkg.set("wan2", "auto", "0");
                net_pkg.set("wan2", "disabled", "1");
            }
        }
        UplinkMode::DualFailover | UplinkMode::DualBalance => {
            // Restore old LAN port on `wan` or `wan2` if switching to a different port
            if !prev_wan_dev.is_empty()
                && !is_pon_dev_name(&prev_wan_dev)
                && strip_vlan_suffix(&prev_wan_dev) != req_lan_port
            {
                return_port_to_br_lan(&prev_wan_dev, &mut br_lan_ports);
            }
            if !prev_wan2_dev.is_empty()
                && !is_pon_dev_name(&prev_wan2_dev)
                && strip_vlan_suffix(&prev_wan2_dev) != req_lan_port
            {
                return_port_to_br_lan(&prev_wan2_dev, &mut br_lan_ports);
            }

            // Detach selected secondary Ethernet WAN port from br-lan
            br_lan_ports.retain(|p| p != &req_lan_port);
            detached_lan_ports.push(req_lan_port.clone());
            if br_lan_ref.is_some() && br_lan_ports.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "BRIDGE_WOULD_BE_EMPTY",
                    "无法移除最后一个管理桥 br-lan 网口，以防管理后台失联",
                    request_id,
                );
            }

            // Primary PON WAN (`wan`) — restores saved PON device AND saved PON proto!
            net_pkg.ensure_named_section("interface", "wan");
            net_pkg.set("wan", "device", &saved_pon_device);
            net_pkg.set("wan", "proto", &saved_pon_proto);
            net_pkg.set("wan", "auto", "1");
            net_pkg.delete_option("wan", "disabled");
            net_pkg.set("wan", "metric", "10");
            let w_pon = if target_mode == UplinkMode::DualBalance {
                pon_weight
            } else {
                10
            };
            net_pkg.set("wan", "weight", &w_pon.to_string());

            // Secondary Ethernet WAN (`wan2`)
            net_pkg.ensure_named_section("interface", "wan2");
            net_pkg.set("wan2", "device", &req_lan_port);
            if let Some(ref proto) = lan_proto {
                net_pkg.set("wan2", "proto", proto);
            } else if net_pkg
                .get("wan2", "proto")
                .is_none_or(|p| p.is_empty() || p == "none")
            {
                net_pkg.set("wan2", "proto", "dhcp");
            }
            net_pkg.set("wan2", "auto", "1");
            net_pkg.delete_option("wan2", "disabled");
            net_pkg.set("wan2", "metric", "20");
            let w_lan = if target_mode == UplinkMode::DualBalance {
                lan_weight
            } else {
                1
            };
            net_pkg.set("wan2", "weight", &w_lan.to_string());
        }
    }

    if let Some(ref sref) = br_lan_ref {
        let port_refs: Vec<&str> = br_lan_ports.iter().map(String::as_str).collect();
        net_pkg.set_list(sref, "ports", &port_refs);
    }
    sync_br_lan_bridge_vlans(&mut net_pkg, &detached_lan_ports, &returned_lan_ports);

    let rendered_net = net_pkg.render();
    let cand_doc = match UciDocument::parse_strict(&rendered_net) {
        Ok(d) => d,
        Err(e) => return HttpResponse::error_json(500, "UCI_VALIDATION_ERROR", &e, request_id),
    };
    if let Err((status, code, msg)) = validate_mgmt_bridge_candidate(&cand_doc, sysroot) {
        return HttpResponse::error_json(status, code, &msg, request_id);
    }

    // Build updated Multi-WAN policy JSON preserving user ISP/custom rules
    let (mwan_en, mwan_mode_str, mwan_pon_w, mwan_lan_w) = match target_mode {
        UplinkMode::SinglePon | UplinkMode::SingleLan => {
            (false, cur_state.mwan_mode.as_str(), pon_weight, lan_weight)
        }
        UplinkMode::DualFailover => (true, "failover", 10, 1),
        UplinkMode::DualBalance => (true, "weighted_balance", pon_weight, lan_weight),
    };
    let rendered_mwan =
        build_updated_mwan_json(sysroot, mwan_en, mwan_mode_str, mwan_pon_w, mwan_lan_w);

    // Ensure firewall `wan` zone includes `wan2` for dual-uplink modes
    let rendered_fw = if matches!(target_mode, UplinkMode::DualFailover | UplinkMode::DualBalance) {
        match ensure_wan2_in_firewall_wan_zone(sysroot) {
            Ok(opt) => opt,
            Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
        }
    } else {
        None
    };

    let rendered_meta =
        render_uplink_meta_uci(target_mode, &req_lan_port, &saved_pon_device, &saved_pon_proto);
    let live = is_live_openwrt_sysroot(sysroot);

    let mut bundle = TxBundle::new("network_core")
        .with_file(TxFileChange::uci("network", "/etc/config/network", rendered_net, 0))
        .with_file(TxFileChange::file(
            MWAN_ISP_REL_PATH,
            rendered_mwan.into_bytes(),
            0o644,
        ))
        .with_file(TxFileChange::uci(
            UPLINK_WIZARD_UCI_PKG,
            UPLINK_WIZARD_UCI_PATH,
            rendered_meta,
            0o644,
        ))
        .with_hook(ReloadHook::Network)
        .with_hook(ReloadHook::Mwan)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

    let fw_changed = rendered_fw.is_some();
    if let Some(fw_text) = rendered_fw {
        bundle = bundle
            .with_file(TxFileChange::uci("firewall", "/etc/config/firewall", fw_text, 0))
            .with_hook(ReloadHook::Firewall);
    }

    let validator = |files: &[TxFileChange]| -> Result<(), TxError> {
        validate_network_uci(files, sysroot)?;
        validate_mwan_bundle(files)?;
        if fw_changed {
            validate_firewall_uci(files, sysroot)?;
        }
        Ok(())
    };

    // Align with `wan_mode.rs`: NEVER synchronously run `/etc/init.d/network reload` before
    // returning HTTP 200 + `tx_id`, otherwise live `br-lan` port edits tear down the browser TCP
    // stream before the 90s confirmation banner is received.
    let reload_fn = || -> Result<(), String> {
        if live {
            schedule_live_network_reload(true);
            schedule_uplink_post_reload(fw_changed);
        }
        Ok(())
    };

    let tx_commit = match commit_timed_tx(sysroot, &bundle, validator, reload_fn) {
        Ok(res) => res,
        Err(err) => return err.to_http_response(request_id),
    };

    let after = inspect_uplink_wizard_state(sysroot, board);
    let msg = format!(
        "已切换至「{}」{}，请在 {} 秒内确认连通性以防自动回滚",
        target_mode.label(),
        if target_mode.uses_lan_wan() {
            format!("（网口 {}）", req_lan_port)
        } else {
            String::new()
        },
        tx_commit.rollback_timeout_s
    );
    let receipt = build_write_receipt(
        board,
        if live {
            HwProgrammed::True
        } else {
            HwProgrammed::NotApplicable
        },
        format!("uplink wizard switched to {}", target_mode.as_str()),
    );

    // Report `applied_live: false` honestly while the delayed 500ms reload thread is pending.
    HttpResponse::json(
        200,
        render_uplink_wizard_json(
            board,
            &after,
            Some(false),
            Some(&msg),
            Some(&tx_commit),
            None,
            &receipt,
        ),
    )
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_sysroot(tag: &str) -> PathBuf {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/ferro_oem_power_{}_{}_{}", std::process::id(), tag, n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/crontabs")).unwrap();
        fs::create_dir_all(dir.join("etc/ferro")).unwrap();
        fs::create_dir_all(dir.join("var/log")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("sys/class/ieee80211/phy0")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            "zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        dir
    }

    fn make_req(method: &str, path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn resp_str(resp: &HttpResponse) -> String {
        String::from_utf8_lossy(&resp.body).into_owned()
    }

    fn write_sample_network(root: &Path) {
        let net = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config device 'lan_dev'
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'
\tlist ports 'lan3'
\tlist ports 'lan4'
\tlist ports 'lan5'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'

config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'
\toption username 'user@isp'
\toption password 'secret!pass'
\toption metric '10'
";
        fs::write(root.join("etc/config/network"), net).unwrap();
        let fw = "\
config defaults
\toption input 'REJECT'
\toption output 'ACCEPT'
\toption forward 'REJECT'

config zone
\toption name 'lan'
\tlist network 'lan'
\toption input 'ACCEPT'
\toption output 'ACCEPT'
\toption forward 'ACCEPT'

config zone
\toption name 'wan'
\tlist network 'wan'
\tlist network 'wan6'
\toption input 'REJECT'
\toption output 'ACCEPT'
\toption forward 'REJECT'
\toption masq '1'
";
        fs::write(root.join("etc/config/firewall"), fw).unwrap();
    }

    #[test]
    fn power_save_only_takes_over_governor_on_toggle_and_rejects_bad_crontab() {
        let root = make_sysroot("ps_governor");
        let pol = root.join("sys/devices/system/cpu/cpufreq/policy0");
        fs::create_dir_all(&pol).unwrap();
        let gov = pol.join("scaling_governor");
        fs::write(&gov, "schedutil\n").unwrap();
        fs::write(pol.join("scaling_available_governors"), "performance schedutil ondemand").unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let post = |body| handle_system_power_save_post(
            &make_req("POST", "/api/system/power-save", body), Some(&root), &board, "test",
        );
        assert_eq!(post(r#"{"lan_eee_enabled":true,"wifi_sleep_start":"19:10"}"#).status, 200);
        assert_eq!(fs::read_to_string(&gov).unwrap(), "schedutil\n");
        fs::write(&gov, "ondemand\n").unwrap();
        assert_eq!(post(r#"{"low_power_mode":true}"#).status, 200);
        assert_eq!(fs::read_to_string(&gov).unwrap(), "schedutil\n");
        assert_eq!(post(r#"{"lan_downspeed_1g":true}"#).status, 200);
        assert_eq!(post(r#"{"low_power_mode":false}"#).status, 200);
        assert_eq!(fs::read_to_string(&gov).unwrap(), "ondemand\n");
        let cfg = root.join("etc/config/ferro_power_save");
        let before = fs::read(&cfg).unwrap();
        fs::create_dir(root.join("etc/crontabs/root")).unwrap();
        assert_eq!(post(r#"{"wifi_sleep_enabled":true,"low_power_mode":true}"#).status, 500);
        assert_eq!(fs::read(cfg).unwrap(), before);
        assert_eq!(fs::read_to_string(gov).unwrap(), "ondemand\n");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn advertised_limit_is_independent_of_link_speed_and_peer() {
        let out = "Supported link modes: 2500baseT/Full\nAdvertised link modes: 100baseT/Full\n\
                   1000baseT/Full 2500baseT/Full\nLink partner advertised link modes: 1000baseT/Full\nSpeed: 1000Mb/s";
        assert_eq!(advertised_max_mbps(out), Some(2500));
        assert_eq!(advertised_max_mbps("Advertised link modes: 1000baseT/Full\nSpeed: Unknown!"), Some(1000));
        assert_eq!(advertised_max_mbps("Link partner advertised link modes: 1000baseT/Full"), None);
        assert!(restore_lan_speed("/usr/bin/false", "lan1").is_err());
        let root = make_sysroot("ps_peer");
        let lan = root.join("sys/class/net/lan1");
        fs::create_dir_all(&lan).unwrap();
        fs::write(lan.join("speed"), "1000").unwrap();
        fs::write(lan.join("carrier"), "1").unwrap();
        fs::write(lan.join("max_speed"), "2500").unwrap();
        fs::write(lan.join("eee_supported"), "1").unwrap();
        let cfg = PowerSaveConfig { lan_downspeed_1g: true, ..Default::default() };
        let probe = || probe_lan_ports_power(Some(&root), &BoardCapabilities::g100s_17n3(), &cfg).0;
        assert!(!probe()[0].downspeed_applied);
        fs::write(lan.join("advertised_mode"), "1000baseT/Full 2500baseT/Full").unwrap();
        assert!(!probe()[0].downspeed_applied);
        fs::write(lan.join("carrier"), "0").unwrap();
        fs::write(lan.join("advertised_mode"), "1000baseT/Full").unwrap();
        assert!(probe()[0].downspeed_applied);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn power_save_persists_uci_updates_cpufreq_eee_and_tagged_wifi_cron_preserving_other_jobs() {
        let root = make_sysroot("ps");
        // Mock cpufreq + LAN ports + pre-existing crontab with auto-reboot & custom job
        let pol0 = root.join("sys/devices/system/cpu/cpufreq/policy0");
        fs::create_dir_all(&pol0).unwrap();
        fs::write(pol0.join("scaling_governor"), "performance\n").unwrap();
        fs::write(
            pol0.join("scaling_available_governors"),
            "performance schedutil ondemand powersave\n",
        )
        .unwrap();
        fs::write(pol0.join("scaling_cur_freq"), "1200000\n").unwrap();
        fs::write(pol0.join("scaling_min_freq"), "688128\n").unwrap();
        fs::write(
            pol0.join("scaling_available_frequencies"),
            "500000 688128 900000 1000000 1100000 1200000\n",
        )
        .unwrap();
        let su_dir = root.join("sys/devices/system/cpu/cpufreq/schedutil");
        fs::create_dir_all(&su_dir).unwrap();
        fs::write(su_dir.join("rate_limit_us"), "300\n").unwrap();
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        )
        .unwrap();

        for (port, speed, eee_sup) in [("lan1", "2500", "1"), ("lan2", "1000", "0")] {
            let pdir = root.join(format!("sys/class/net/{port}"));
            fs::create_dir_all(&pdir).unwrap();
            fs::write(pdir.join("carrier"), "1\n").unwrap();
            fs::write(pdir.join("speed"), format!("{speed}\n")).unwrap();
            fs::write(pdir.join("eee_supported"), format!("{eee_sup}\n")).unwrap();
            fs::write(pdir.join("eee_enabled"), "0\n").unwrap();
            if speed == "2500" {
                fs::write(pdir.join("advertised_mode"), "2500baseT/Full\n").unwrap();
            }
        }

        let init_cron = "\
# Custom backup job
15 3 * * * /usr/bin/custom-backup.sh
0 4 * * * sleep 70 && touch /etc/banner && /sbin/reboot # ferro-auto-reboot
";
        fs::write(root.join("etc/crontabs/root"), init_cron).unwrap();
        let board = BoardCapabilities::detect(Some(&root));

        // Enable low_power_mode + 1G downspeed + Wi-Fi sleep schedule
        let resp = handle_system_power_save_post(
            &make_req(
                "POST",
                "/api/system/power-save",
                r#"{"low_power_mode":true,"lan_eee_enabled":true,"lan_downspeed_1g":true,"wifi_sleep_enabled":true,"wifi_sleep_start":"23:30","wifi_sleep_end":"06:45"}"#,
            ),
            Some(&root),
            &board,
            "req-ps-1",
        );
        let body1 = resp_str(&resp);
        assert_eq!(resp.status, 200, "body: {body1}");
        assert!(body1.contains("\"low_power_mode\":true"));
        assert!(body1.contains("\"cpu_governor\":\"schedutil\""));
        assert!(body1.contains("\"wifi_sleep_cron_installed\":true"));
        assert!(body1.contains("\"cpufreq_supported\":true"));
        assert!(body1.contains("\"lan_eee_supported\":true"));

        // Verify sysfs governor, idle floor, schedutil rate_limit_us, EEE, and advertised_mode updated honestly
        assert_eq!(fs::read_to_string(pol0.join("scaling_governor")).unwrap().trim(), "schedutil");
        assert_eq!(fs::read_to_string(pol0.join("scaling_min_freq")).unwrap().trim(), "500000");
        assert_eq!(
            fs::read_to_string(su_dir.join("rate_limit_us")).unwrap().trim(),
            "25000"
        );
        let cf_uci_after = fs::read_to_string(root.join("etc/config/cpufreq")).unwrap();
        assert!(cf_uci_after.contains("option minfreq '500000'"), "{cf_uci_after}");
        assert_eq!(
            fs::read_to_string(root.join("sys/class/net/lan1/eee_enabled")).unwrap().trim(),
            "1"
        );
        assert_eq!(
            fs::read_to_string(root.join("sys/class/net/lan2/eee_enabled")).unwrap().trim(),
            "0",
            "unsupported port must not be falsely flipped"
        );
        assert_eq!(
            fs::read_to_string(root.join("sys/class/net/lan1/advertised_mode")).unwrap().trim(),
            "1000baseT/Full"
        );

        // Verify crontab preserves user job & auto-reboot while adding tagged Wi-Fi sleep lines
        let cron_after = fs::read_to_string(root.join("etc/crontabs/root")).unwrap();
        assert!(cron_after.contains("15 3 * * * /usr/bin/custom-backup.sh"));
        assert!(cron_after.contains("# ferro-auto-reboot"));
        assert!(cron_after.contains("30 23 * * * /sbin/wifi down # ferro-wifi-sleep-off"));
        assert!(cron_after.contains("45 6 * * * /sbin/wifi up # ferro-wifi-sleep-on"));

        // Verify GET reflects persisted config + live status
        let get_ps = handle_system_power_save_get(Some(&root), &board);
        let get_ps_body = resp_str(&get_ps);
        assert_eq!(get_ps.status, 200);
        assert!(get_ps_body.contains("\"wifi_sleep_start\":\"23:30\""));
        assert!(get_ps_body.contains("\"wifi_sleep_end\":\"06:45\""));
        assert!(get_ps_body.contains("\"wifi_sleep_cron_installed\":true"));

        // Disable low_power_mode & wifi_sleep: restores performance governor and cleans ONLY Wi-Fi sleep lines
        let resp2 = handle_system_power_save_post(
            &make_req(
                "POST",
                "/api/system/power-save",
                r#"{"low_power_mode":false,"lan_eee_enabled":false,"lan_downspeed_1g":false,"wifi_sleep_enabled":false}"#,
            ),
            Some(&root),
            &board,
            "req-ps-2",
        );
        assert_eq!(resp2.status, 200);
        assert_eq!(fs::read_to_string(pol0.join("scaling_governor")).unwrap().trim(), "performance");
        assert_eq!(
            fs::read_to_string(root.join("sys/class/net/lan1/eee_enabled")).unwrap().trim(),
            "0"
        );
        let cron_clean = fs::read_to_string(root.join("etc/crontabs/root")).unwrap();
        assert!(cron_clean.contains("/usr/bin/custom-backup.sh"));
        assert!(cron_clean.contains("# ferro-auto-reboot"));
        assert!(!cron_clean.contains("# ferro-wifi-sleep-off"));
        assert!(!cron_clean.contains("# ferro-wifi-sleep-on"));

        // Reject invalid HH:MM and identical start/end
        let bad_time = handle_system_power_save_post(
            &make_req("POST", "/api/system/power-save", r#"{"wifi_sleep_start":"25:00"}"#),
            Some(&root),
            &board,
            "req-ps-bad1",
        );
        assert_eq!(bad_time.status, 400);
        let same_time = handle_system_power_save_post(
            &make_req(
                "POST",
                "/api/system/power-save",
                r#"{"wifi_sleep_enabled":true,"wifi_sleep_start":"23:00","wifi_sleep_end":"23:00"}"#,
            ),
            Some(&root),
            &board,
            "req-ps-bad2",
        );
        assert_eq!(same_time.status, 400);

        // Asymmetric schedutil knobs (up_rate_limit_us / down_rate_limit_us) take precedence over legacy rate_limit_us
        let pol0_su = pol0.join("schedutil");
        fs::create_dir_all(&pol0_su).unwrap();
        fs::write(pol0_su.join("up_rate_limit_us"), "500\n").unwrap();
        fs::write(pol0_su.join("down_rate_limit_us"), "500\n").unwrap();
        fs::write(pol0_su.join("rate_limit_us"), "300\n").unwrap();
        fs::write(su_dir.join("up_rate_limit_us"), "500\n").unwrap();
        fs::write(su_dir.join("down_rate_limit_us"), "500\n").unwrap();
        fs::write(su_dir.join("rate_limit_us"), "300\n").unwrap();

        let resp_asym = handle_system_power_save_post(
            &make_req("POST", "/api/system/power-save", r#"{"low_power_mode":true}"#),
            Some(&root),
            &board,
            "req-ps-asym",
        );
        assert_eq!(resp_asym.status, 200);
        assert_eq!(fs::read_to_string(pol0_su.join("up_rate_limit_us")).unwrap().trim(), "2000");
        assert_eq!(fs::read_to_string(pol0_su.join("down_rate_limit_us")).unwrap().trim(), "50000");
        assert_eq!(fs::read_to_string(pol0_su.join("rate_limit_us")).unwrap().trim(), "300");
        assert_eq!(fs::read_to_string(su_dir.join("up_rate_limit_us")).unwrap().trim(), "2000");
        assert_eq!(fs::read_to_string(su_dir.join("down_rate_limit_us")).unwrap().trim(), "50000");
        assert_eq!(fs::read_to_string(su_dir.join("rate_limit_us")).unwrap().trim(), "300");

        // Exiting low_power_mode must NOT clobber an active userspace governor with performance
        fs::write(pol0.join("scaling_governor"), "userspace\n").unwrap();
        let resp_keep_us = handle_system_power_save_post(
            &make_req("POST", "/api/system/power-save", r#"{"low_power_mode":false}"#),
            Some(&root),
            &board,
            "req-ps-keep-userspace",
        );
        let body_keep_us = resp_str(&resp_keep_us);
        assert_eq!(resp_keep_us.status, 200, "body: {body_keep_us}");
        assert_eq!(fs::read_to_string(pol0.join("scaling_governor")).unwrap().trim(), "userspace");
        assert!(body_keep_us.contains("\"warnings\":[]"), "body: {body_keep_us}");

        // Unified panel skip_cpu_governor preserves live governor without spurious warnings
        let resp_skip_on = handle_system_power_save_post(
            &make_req(
                "POST",
                "/api/system/power-save",
                r#"{"low_power_mode":true,"skip_cpu_governor":true}"#,
            ),
            Some(&root),
            &board,
            "req-ps-skip-on",
        );
        let body_skip_on = resp_str(&resp_skip_on);
        assert_eq!(resp_skip_on.status, 200, "body: {body_skip_on}");
        assert_eq!(fs::read_to_string(pol0.join("scaling_governor")).unwrap().trim(), "userspace");
        assert!(body_skip_on.contains("\"warnings\":[]"), "body: {body_skip_on}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn boot_reconcile_enforces_saved_eee_and_1g_downspeed_policy() {
        // PHY power-on defaults: EEE on, all speeds advertised.  Config says EEE off + 1G cap.
        let root = make_sysroot("ps-reconcile");
        fs::write(
            root.join("proc/device-tree/compatible"),
            "zte,f7005mv3\0zte,zx279133\0",
        )
        .unwrap();
        let p1 = root.join("sys/class/net/lan1");
        fs::create_dir_all(&p1).unwrap();
        fs::write(p1.join("carrier"), "1\n").unwrap();
        fs::write(p1.join("speed"), "2500\n").unwrap();
        fs::write(p1.join("eee_supported"), "1\n").unwrap();
        fs::write(p1.join("eee_enabled"), "1\n").unwrap();
        fs::write(p1.join("advertised_mode"), "2500baseT/Full\n").unwrap();
        let p2 = root.join("sys/class/net/lan2");
        fs::create_dir_all(&p2).unwrap();
        fs::write(p2.join("eee_supported"), "0\n").unwrap();
        fs::write(
            root.join("etc/config/ferro_power_save"),
            "config power_save 'main'\n\toption low_power_mode '0'\n\toption lan_eee_enabled '0'\n\toption lan_downspeed_1g '1'\n",
        )
        .unwrap();

        reconcile_lan_power_save_on_boot(Some(&root));
        assert_eq!(fs::read_to_string(p1.join("eee_enabled")).unwrap().trim(), "0");
        assert_eq!(
            fs::read_to_string(p1.join("advertised_mode")).unwrap().trim(),
            "1000baseT/Full"
        );

        // low_power_mode implies EEE on; state is reconciled back up when it was off.
        fs::write(p1.join("eee_enabled"), "0\n").unwrap();
        fs::write(
            root.join("etc/config/ferro_power_save"),
            "config power_save 'main'\n\toption low_power_mode '1'\n\toption lan_eee_enabled '0'\n\toption lan_downspeed_1g '0'\n",
        )
        .unwrap();
        reconcile_lan_power_save_on_boot(Some(&root));
        assert_eq!(fs::read_to_string(p1.join("eee_enabled")).unwrap().trim(), "1");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_ethtool_show_eee_supports_legacy_and_netlink_formats() {
        // Legacy ethtool format with "EEE status:" prefix
        assert_eq!(
            parse_ethtool_show_eee("EEE settings for lan1:\n\tEEE status: enabled - active\n", ""),
            (true, Some(true))
        );
        assert_eq!(
            parse_ethtool_show_eee("EEE settings for lan1:\n\tEEE status: disabled\n", ""),
            (true, Some(false))
        );
        // OpenWrt 25.12 netlink ethtool format (standalone status line after header)
        let nl_disabled = "EEE settings for lan1:\ndisabled\n0 (us)\n\tSupported EEE link modes:  100baseT/Full\n";
        assert_eq!(parse_ethtool_show_eee(nl_disabled, ""), (true, Some(false)));
        let nl_enabled = "EEE settings for lan2:\nenabled - inactive\n8 (us)\n\tSupported EEE link modes:  100baseT/Full\n";
        assert_eq!(parse_ethtool_show_eee(nl_enabled, ""), (true, Some(true)));
        // Unsupported device
        assert_eq!(
            parse_ethtool_show_eee("", "Cannot get EEE settings: Operation not supported\n"),
            (false, None)
        );
    }

    #[test]
    fn pon_missing_data_and_software_only_checks_never_claim_hardware_success() {
        let root = make_sysroot("pon_missing");
        let board = BoardCapabilities::g100s_17n3();
        let post = |body| resp_str(&handle_wan_pon_alarms_post(
            &make_req("POST", "/api/wan/pon-alarms", body), Some(&root), &board, "test",
        ));
        let check = || post(r#"{"action":"self_check"}"#);
        let save = || post(r#"{"action":"set_rogue_check","enabled":true}"#);
        let absent = check();
        assert!(absent.contains(r#""rogue_status":"unavailable""#) && absent.contains(r#""self_check_passed":false"#));
        let pon = root.join("sys/class/pon/pon0");
        fs::create_dir_all(&pon).unwrap();
        fs::write(pon.join("los"), "0").unwrap();
        let empty = check();
        assert!(empty.contains("insufficient_data") && empty.contains(r#""self_check_passed":false"#));
        let software = save();
        assert!(software.contains(r#""rogue_check_mode":"software""#));
        assert!(!software.contains(r#""hw_programmed":"true""#));
        fs::create_dir(pon.join("rogue_check")).unwrap();
        assert!(save().contains(r#""hw_programmed":"false""#));
        fs::remove_dir(pon.join("rogue_check")).unwrap();
        fs::write(pon.join("rogue_check"), "0").unwrap();
        assert!(save().contains(r#""hw_programmed":"true""#));
        fs::write(pon.join("tx_fault"), "1").unwrap();
        assert!(check().contains("rogue_detected"));
        fs::remove_file(pon.join("tx_fault")).unwrap();
        assert!(check().contains("insufficient_data"));
        assert!(read_pon_alarm_ring(Some(&root)).last().unwrap().active);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pon_alarms_detects_rogue_tx_los_temp_maintains_bounded_ring_and_clears() {
        let root = make_sysroot("pon");
        let pon_dir = root.join("sys/class/pon/pon0");
        fs::create_dir_all(&pon_dir).unwrap();
        fs::write(pon_dir.join("los"), "1\n").unwrap();
        fs::write(pon_dir.join("tx_laser"), "1\n").unwrap();
        fs::write(pon_dir.join("temp_c"), "79.5\n").unwrap();
        fs::write(pon_dir.join("tx_dbm"), "8.4\n").unwrap();
        fs::write(pon_dir.join("bias_ma"), "72.0\n").unwrap();
        fs::write(pon_dir.join("o_state"), "O1\n").unwrap();
        fs::write(pon_dir.join("rogue_check"), "1\n").unwrap();
        fs::write(
            root.join("etc/config/zte_pon"),
            "config pon 'main'\n\toption mode 'xgpon'\n",
        )
        .unwrap();

        let board = BoardCapabilities::detect(Some(&root));

        // 1. GET detects LOS + HIGH_TEMP + ROGUE_TX and logs them into bounded JSONL ring
        let get1 = handle_wan_pon_alarms_get(Some(&root), &board);
        let get1_b = resp_str(&get1);
        assert_eq!(get1.status, 200, "body: {get1_b}");
        assert!(get1_b.contains("\"rogue_check_enabled\":true"));
        assert!(get1_b.contains("\"rogue_status\":\"rogue_detected\""));
        assert!(get1_b.contains("\"code\":\"LOS\""));
        assert!(get1_b.contains("\"code\":\"HIGH_TEMP\""));
        assert!(get1_b.contains("\"code\":\"ROGUE_TX\""));
        assert_eq!(read_pon_alarm_ring(Some(&root)).len(), 3);

        // 2. Immediate second GET deduplicates active alarms (zero log flood)
        let _ = handle_wan_pon_alarms_get(Some(&root), &board);
        assert_eq!(read_pon_alarm_ring(Some(&root)).len(), 3);

        // 2b. On-demand self_check reports failure while rogue_tx condition persists
        let sc_fail = handle_wan_pon_alarms_post(
            &make_req("POST", "/api/wan/pon-alarms", r#"{"action":"self_check"}"#),
            Some(&root),
            &board,
            "req-pon-sc",
        );
        assert_eq!(sc_fail.status, 200);
        assert!(resp_str(&sc_fail).contains("\"self_check_passed\":false"));

        // 3. Toggle rogue_check_enabled -> false persists in ferro_pon_guard + zte_pon + sysfs knob
        let toggle = handle_wan_pon_alarms_post(
            &make_req(
                "POST",
                "/api/wan/pon-alarms",
                r#"{"action":"set_rogue_check","rogue_check_enabled":false}"#,
            ),
            Some(&root),
            &board,
            "req-pon-1",
        );
        let toggle_b = resp_str(&toggle);
        assert_eq!(toggle.status, 200, "body: {toggle_b}");
        assert!(toggle_b.contains("\"rogue_check_enabled\":false"));
        assert!(toggle_b.contains("\"rogue_status\":\"disabled\""));
        assert_eq!(fs::read_to_string(pon_dir.join("rogue_check")).unwrap().trim(), "0");
        assert!(
            fs::read_to_string(root.join("etc/config/zte_pon"))
                .unwrap()
                .contains("option rogue_check_enabled '0'")
        );

        // 3b. Optical conditions recover -> recovery entries appended cleanly
        fs::write(pon_dir.join("los"), "0\n").unwrap();
        fs::write(pon_dir.join("temp_c"), "46.0\n").unwrap();
        fs::write(pon_dir.join("tx_dbm"), "2.3\n").unwrap();
        fs::write(pon_dir.join("bias_ma"), "16.0\n").unwrap();
        fs::write(pon_dir.join("o_state"), "O5\n").unwrap();
        let sc_ok = handle_wan_pon_alarms_post(
            &make_req("POST", "/api/wan/pon-alarms", r#"{"action":"self_check"}"#),
            Some(&root),
            &board,
            "req-pon-sc-ok",
        );
        assert_eq!(sc_ok.status, 200);
        assert!(resp_str(&sc_ok).contains("\"self_check_passed\":true"));
        assert!(read_pon_alarm_ring(Some(&root)).iter().any(|e| e.code == "LOS" && !e.active));

        // 4. Verify bounded ring cap (128 entries) when pre-seeded with 150 entries
        let mut big_ring = String::new();
        for i in 0..150u64 {
            big_ring.push_str(&format!(
                "{{\"ts_sec\":{},\"code\":\"LOW_RX\",\"severity\":\"warning\",\"source\":\"test\",\"active\":true,\"message\":\"m{}\"}}\n",
                1700000000 + i,
                i
            ));
        }
        fs::write(root.join("var/log/ferro-pon-alarms.jsonl"), big_ring).unwrap();
        let capped = read_pon_alarm_ring(Some(&root));
        assert_eq!(capped.len(), MAX_PON_ALARM_ENTRIES);
        assert_eq!(capped.first().unwrap().ts_sec, 1700000022);

        // 5. Clear action empties ring log
        let cleared = handle_wan_pon_alarms_post(
            &make_req("POST", "/api/wan/pon-alarms", r#"{"action":"clear"}"#),
            Some(&root),
            &board,
            "req-pon-clear",
        );
        let cleared_b = resp_str(&cleared);
        assert_eq!(cleared.status, 200);
        assert!(cleared_b.contains("\"cleared\":true"));
        assert!(cleared_b.contains("\"history_count\":0"));
        assert!(read_pon_alarm_ring(Some(&root)).is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uplink_wizard_switches_across_all_four_modes_preserving_pon_vlan_and_br_lan_safety() {
        let root = make_sysroot("uplink");
        write_sample_network(&root);
        for dev in ["pon", "lan1", "lan2", "lan3", "lan4", "lan5"] {
            fs::create_dir_all(root.join(format!("sys/class/net/{dev}"))).unwrap();
        }
        let board = BoardCapabilities::detect(Some(&root));

        // Initial state is single_pon with pon.41
        let g0 = handle_wan_uplink_wizard_get(Some(&root), &board);
        let g0_b = resp_str(&g0);
        assert_eq!(g0.status, 200);
        assert!(g0_b.contains("\"mode\":\"single_pon\""));
        assert!(g0_b.contains("\"wan_device\":\"pon.41\""));

        // 1. Switch to single_lan (lan1) with frontend's default lan_proto="dhcp":
        //    detaches lan1 from br-lan, preserves PPPoE creds & saved_pon_device=pon.41 + saved_pon_proto=pppoe
        let r1 = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"single_lan","lan_port":"lan1","lan_proto":"dhcp"}"#,
            ),
            Some(&root),
            &board,
            "req-up-1",
        );
        let r1_b = resp_str(&r1);
        assert_eq!(r1.status, 200, "single_lan failed: {r1_b}");
        assert!(r1_b.contains("\"mode\":\"single_lan\""));
        assert!(r1_b.contains("\"wan_proto\":\"dhcp\""));
        assert!(r1_b.contains("\"confirm_required\":true"));
        assert!(r1_b.contains("\"saved_pon_device\":\"pon.41\""));
        assert!(r1_b.contains("\"saved_pon_proto\":\"pppoe\""));
        let net1 = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(net1.contains("option password 'secret!pass'"));
        assert!(net1.contains("option device 'lan1'"));
        assert!(net1.contains("option proto 'dhcp'"));
        assert!(!net1.contains("list ports 'lan1'"));
        assert!(net1.contains("list ports 'lan2'"));

        // Confirm tx1
        let tx1 = extract_json_string(&r1_b, "tx_id").unwrap();
        let c1 = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                &format!(r#"{{"action":"confirm_tx","tx_id":"{tx1}"}}"#),
            ),
            Some(&root),
            &board,
            "req-up-c1",
        );
        assert_eq!(c1.status, 200, "confirm tx1 failed: {}", resp_str(&c1));

        // 2. Switch to dual_failover (PON + lan2): restores lan1 to br-lan, restores wan=pon.41 AND wan.proto=pppoe, creates wan2=lan2(dhcp)
        let r2 = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"dual_failover","lan_port":"lan2","lan_proto":"dhcp"}"#,
            ),
            Some(&root),
            &board,
            "req-up-2",
        );
        let r2_b = resp_str(&r2);
        assert_eq!(r2.status, 200, "dual_failover failed: {r2_b}");
        assert!(r2_b.contains("\"mode\":\"dual_failover\""));
        assert!(r2_b.contains("\"wan_device\":\"pon.41\""));
        assert!(r2_b.contains("\"wan_proto\":\"pppoe\""), "wan.proto must restore pppoe: {r2_b}");
        assert!(r2_b.contains("\"wan2_device\":\"lan2\""));
        assert!(r2_b.contains("\"wan2_proto\":\"dhcp\""));
        assert!(r2_b.contains("\"mwan_enabled\":true"));
        let net2 = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(net2.contains("list ports 'lan1'"), "lan1 must be returned to br-lan: {net2}");
        assert!(!net2.contains("list ports 'lan2'"), "lan2 must be detached from br-lan: {net2}");
        let fw2 = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
        assert!(fw2.contains("list network 'wan2'"), "wan2 must join firewall wan zone: {fw2}");
        let mwan2 = fs::read_to_string(root.join("etc/ferro/mwan-isp.json")).unwrap();
        assert!(mwan2.contains("\"enabled\":true"));
        assert!(mwan2.contains("\"mode\":\"failover\""));

        // Confirm tx2
        let tx2 = extract_json_string(&r2_b, "tx_id").unwrap();
        assert_eq!(
            handle_wan_uplink_wizard_post(
                &make_req(
                    "POST",
                    "/api/wan/uplink-wizard",
                    &format!(r#"{{"action":"confirm_tx","tx_id":"{tx2}"}}"#),
                ),
                Some(&root),
                &board,
                "req-up-c2",
            )
            .status,
            200
        );

        // 3. Switch to dual_balance with 70/30 weights
        let r3 = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"dual_balance","lan_port":"lan2","pon_weight":70,"lan_weight":30}"#,
            ),
            Some(&root),
            &board,
            "req-up-3",
        );
        let r3_b = resp_str(&r3);
        assert_eq!(r3.status, 200, "dual_balance failed: {r3_b}");
        assert!(r3_b.contains("\"mode\":\"dual_balance\""));
        assert!(r3_b.contains("\"pon_weight\":70"));
        assert!(r3_b.contains("\"lan_weight\":30"));
        let mwan3 = fs::read_to_string(root.join("etc/ferro/mwan-isp.json")).unwrap();
        assert!(mwan3.contains("\"mode\":\"weighted_balance\""));

        let tx3 = extract_json_string(&r3_b, "tx_id").unwrap();
        assert_eq!(
            handle_wan_uplink_wizard_post(
                &make_req(
                    "POST",
                    "/api/wan/uplink-wizard",
                    &format!(r#"{{"action":"confirm_tx","tx_id":"{tx3}"}}"#),
                ),
                Some(&root),
                &board,
                "req-up-c3",
            )
            .status,
            200
        );

        // 4. Switch back to single_pon: disables wan2 cleanly, returns lan2 to br-lan, disables mwan
        let r4 = handle_wan_uplink_wizard_post(
            &make_req("POST", "/api/wan/uplink-wizard", r#"{"mode":"single_pon"}"#),
            Some(&root),
            &board,
            "req-up-4",
        );
        let r4_b = resp_str(&r4);
        assert_eq!(r4.status, 200, "single_pon restore failed: {r4_b}");
        assert!(r4_b.contains("\"mode\":\"single_pon\""));
        assert!(r4_b.contains("\"wan_device\":\"pon.41\""));
        assert!(r4_b.contains("\"mwan_enabled\":false"));
        let net4 = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(net4.contains("list ports 'lan2'"), "lan2 must return to br-lan: {net4}");
        assert!(net4.contains("option disabled '1'"));

        // Reject invalid mode and invalid port
        assert_eq!(
            handle_wan_uplink_wizard_post(
                &make_req("POST", "/api/wan/uplink-wizard", r#"{"mode":"bogus"}"#),
                Some(&root),
                &board,
                "req-up-bad1",
            )
            .status,
            400
        );
        assert_eq!(
            handle_wan_uplink_wizard_post(
                &make_req(
                    "POST",
                    "/api/wan/uplink-wizard",
                    r#"{"mode":"single_lan","lan_port":"pon"}"#,
                ),
                Some(&root),
                &board,
                "req-up-bad2",
            )
            .status,
            400
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn capability_guards_block_wifi_sleep_without_wifi_and_pon_uplink_without_pon() {
        let root = make_sysroot("caps");
        write_sample_network(&root);
        let mut board = BoardCapabilities::detect(Some(&root));
        board.has_wifi = false;
        board.has_pon = false;

        let wifi_rej = handle_system_power_save_post(
            &make_req(
                "POST",
                "/api/system/power-save",
                r#"{"wifi_sleep_enabled":true,"wifi_sleep_start":"23:00","wifi_sleep_end":"07:00"}"#,
            ),
            Some(&root),
            &board,
            "req-cap-1",
        );
        assert_eq!(wifi_rej.status, 400);

        let pon_rej = handle_wan_uplink_wizard_post(
            &make_req("POST", "/api/wan/uplink-wizard", r#"{"mode":"dual_failover"}"#),
            Some(&root),
            &board,
            "req-cap-2",
        );
        assert_eq!(pon_rej.status, 400);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uplink_wizard_blocks_emptying_last_br_lan_port_and_supports_tx_rollback() {
        let root = make_sysroot("rollback");
        write_sample_network(&root);
        for dev in ["pon", "lan1", "lan2", "lan3", "lan4", "lan5"] {
            fs::create_dir_all(root.join(format!("sys/class/net/{dev}"))).unwrap();
        }
        let board = BoardCapabilities::detect(Some(&root));

        // Switch to dual_failover then rollback_tx restores original single_pon network & mwan
        let orig_net = fs::read_to_string(root.join("etc/config/network")).unwrap();
        let r = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"dual_failover","lan_port":"lan1"}"#,
            ),
            Some(&root),
            &board,
            "req-rb-1",
        );
        let r_b = resp_str(&r);
        assert_eq!(r.status, 200, "dual_failover failed: {r_b}");
        let tx_id = extract_json_string(&r_b, "tx_id").unwrap();
        let rb = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                &format!(r#"{{"action":"rollback_tx","tx_id":"{tx_id}"}}"#),
            ),
            Some(&root),
            &board,
            "req-rb-2",
        );
        assert_eq!(rb.status, 200, "rollback failed: {}", resp_str(&rb));
        assert_eq!(
            fs::read_to_string(root.join("etc/config/network")).unwrap(),
            orig_net
        );

        // Anti-brick: refuse detaching the only remaining port in br-lan
        let single_port_net = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config device 'lan_dev'
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'

config interface 'wan'
\toption device 'pon'
\toption proto 'dhcp'
";
        fs::write(root.join("etc/config/network"), single_port_net).unwrap();
        let blocked = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"single_lan","lan_port":"lan1"}"#,
            ),
            Some(&root),
            &board,
            "req-rb-empty",
        );
        assert_eq!(blocked.status, 400);
        assert!(resp_str(&blocked).contains("BRIDGE_WOULD_BE_EMPTY"));

        // Unplugged fiber (LOS=1, tx_laser=1, tx_dbm=-40.0) must trigger LOS only, NOT false-positive ROGUE_TX
        let pon_dir = root.join("sys/class/pon/pon0");
        fs::create_dir_all(&pon_dir).unwrap();
        fs::write(pon_dir.join("los"), "1\n").unwrap();
        fs::write(pon_dir.join("tx_laser"), "1\n").unwrap();
        fs::write(pon_dir.join("tx_dbm"), "-40.0\n").unwrap();
        fs::write(pon_dir.join("bias_ma"), "0.0\n").unwrap();
        fs::write(pon_dir.join("o_state"), "O1\n").unwrap();
        let unplugged = handle_wan_pon_alarms_get(Some(&root), &board);
        let unplugged_b = resp_str(&unplugged);
        assert_eq!(unplugged.status, 200);
        assert!(unplugged_b.contains("\"code\":\"LOS\""));
        assert!(!unplugged_b.contains("\"code\":\"ROGUE_TX\""), "unplugged dark laser must not false-positive ROGUE_TX: {unplugged_b}");
        assert!(unplugged_b.contains("\"rogue_status\":\"normal\""));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uplink_wizard_restores_pppoe_proto_blocks_iptv_l3_conflicts_and_syncs_bridge_vlans() {
        let root = make_sysroot("bvlan");
        for dev in ["pon", "lan1", "lan2", "lan3", "lan4", "lan5"] {
            fs::create_dir_all(root.join(format!("sys/class/net/{dev}"))).unwrap();
        }
        let vf_net = "\
# Preserve user comment in network UCI
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config device 'lan_dev'
\toption name 'br-lan'
\toption type 'bridge'
\toption vlan_filtering '1'
\tlist ports 'lan1'
\tlist ports 'lan2'
\tlist ports 'lan3'
\tlist ports 'lan4'

config bridge-vlan
\toption device 'br-lan'
\toption vlan '1'
\tlist ports 'lan1:u*'
\tlist ports 'lan2:u*'
\tlist ports 'lan3:u*'

config bridge-vlan
\toption device 'br-lan'
\toption vlan '10'
\tlist ports 'lan1:t'
\tlist ports 'lan2:t'

config interface 'lan'
\toption device 'br-lan.1'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'

config interface 'guest'
\toption device 'lan4'
\toption proto 'static'
\toption ipaddr '192.168.20.1'
\toption netmask '255.255.255.0'

config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'
\toption username 'ftth@ct'
\toption password 'pw#123'
\toption metric '10'
";
        fs::write(root.join("etc/config/network"), vf_net).unwrap();
        fs::write(
            root.join("etc/config/zte_iptv"),
            "config iptv 'main'\n\tlist _pulled_ports 'lan5'\n",
        )
        .unwrap();
        let board = BoardCapabilities::detect(Some(&root));

        // 1. IPTV-owned port (`lan5`) and active L3 interface port (`lan4` -> guest) MUST be rejected with 409
        let iptv_rej = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"single_lan","lan_port":"lan5","lan_proto":"dhcp"}"#,
            ),
            Some(&root),
            &board,
            "req-bv-iptv",
        );
        assert_eq!(iptv_rej.status, 409, "IPTV port must be rejected: {}", resp_str(&iptv_rej));

        let l3_rej = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"single_lan","lan_port":"lan4","lan_proto":"dhcp"}"#,
            ),
            Some(&root),
            &board,
            "req-bv-l3",
        );
        assert_eq!(l3_rej.status, 409, "guest L3 port must be rejected: {}", resp_str(&l3_rej));

        // 2. Switch single_pon (pppoe) -> single_lan (lan1, dhcp):
        //    removes lan1 from br-lan AND strips lan1:u* & lan1:t from ALL br-lan bridge-vlan sections!
        let r1 = handle_wan_uplink_wizard_post(
            &make_req(
                "POST",
                "/api/wan/uplink-wizard",
                r#"{"mode":"single_lan","lan_port":"lan1","lan_proto":"dhcp"}"#,
            ),
            Some(&root),
            &board,
            "req-bv-1",
        );
        let r1_b = resp_str(&r1);
        assert_eq!(r1.status, 200, "single_lan on vlan_filtering br-lan failed: {r1_b}");
        assert!(r1_b.contains("\"saved_pon_proto\":\"pppoe\""));
        assert!(r1_b.contains("\"wan_proto\":\"dhcp\""));
        let net1 = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(net1.contains("# Preserve user comment in network UCI"), "comments must be preserved losslessly");
        assert!(!net1.contains("list ports 'lan1'"));
        assert!(!net1.contains("lan1:u*"), "lan1:u* must be removed from bridge-vlan: {net1}");
        assert!(!net1.contains("lan1:t"), "lan1:t must be removed from bridge-vlan: {net1}");
        assert!(net1.contains("list ports 'lan2:u*'"));
        assert!(net1.contains("list ports 'lan3:u*'"));

        let tx1 = extract_json_string(&r1_b, "tx_id").unwrap();
        assert_eq!(
            handle_wan_uplink_wizard_post(
                &make_req(
                    "POST",
                    "/api/wan/uplink-wizard",
                    &format!(r#"{{"action":"confirm_tx","tx_id":"{tx1}"}}"#),
                ),
                Some(&root),
                &board,
                "req-bv-c1",
            )
            .status,
            200
        );

        // 3. Switch back single_lan (dhcp) -> single_pon:
        //    restores wan.device='pon.41', wan.proto='pppoe', AND restores 'lan1:u*' into mgmt bridge-vlan (vlan 1)!
        let r2 = handle_wan_uplink_wizard_post(
            &make_req("POST", "/api/wan/uplink-wizard", r#"{"mode":"single_pon"}"#),
            Some(&root),
            &board,
            "req-bv-2",
        );
        let r2_b = resp_str(&r2);
        assert_eq!(r2.status, 200, "single_pon restore failed: {r2_b}");
        assert!(r2_b.contains("\"wan_device\":\"pon.41\""));
        assert!(r2_b.contains("\"wan_proto\":\"pppoe\""), "must restore pppoe proto: {r2_b}");
        let net2 = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(net2.contains("# Preserve user comment in network UCI"));
        assert!(net2.contains("option proto 'pppoe'"));
        assert!(net2.contains("option username 'ftth@ct'"));
        assert!(net2.contains("option password 'pw#123'"));
        assert!(net2.contains("list ports 'lan1'"));
        assert!(net2.contains("list ports 'lan1:u*'"), "lan1:u* must return to mgmt bridge-vlan: {net2}");

        let _ = fs::remove_dir_all(&root);
    }
}
