// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 4: LAN Security Guard & NAT ALG Control Plane.
//!
//! Manages three deterministic kernel/nftables security mechanisms persisted in
//! `/etc/config/ferro_sec_guard` and enforced via OpenWrt `fw4` snippets:
//! - **DHCP Snooping (Rogue Router Block)**: drops unauthorized DHCP server
//!   responses (`udp sport 67`) received on untrusted LAN bridge ports via
//!   `table bridge ferro_lan_guard` (`input`/`forward` hooks only — never
//!   blocking local router `dnsmasq` output!), with clean `inet` fallback when
//!   bridge nftables support is absent.
//! - **ARP / DHCP / IGMP Flood Guard & Static ARP Binding**: enforces bounded
//!   `limit rate over <N>/second drop` rules and optional permanent neighbor
//!   binding (`ip neigh replace ... nud permanent`) from `/etc/config/dhcp`
//!   static leases.
//! - **NAT ALG Toggles**: controls `nf_conntrack` CT helper attachment
//!   (`ftp`, `sip`, `h323`, `pptp`, `rtsp`) and forwarded passthrough rules
//!   (`ipsec`, `l2tp`) with honest per-ALG kernel helper probing against
//!   `/sys/module/*`, `/proc/kallsyms`, and `/lib/modules/*`.
//!
//! Firewall4 layout safety:
//! - `/etc/nftables.d/95-ferro-lan-guard.nft` contains strictly `table inet fw4`
//!   body items (`ct helper`, `chain`) because `fw4` includes `/etc/nftables.d/*.nft`
//!   inside `table inet fw4 { ... }`.
//! - `/usr/share/nftables.d/ruleset-post/95-ferro-lan-guard-bridge.nft` contains
//!   standalone top-level `table bridge ferro_lan_guard` (or `table arp` fallback),
//!   auto-included by `fw4` outside `table inet fw4` on every reload and reboot.
//! - Every live write pre-checks both snippets via `nft -c -f` and rolls back
//!   atomically if validation or `firewall reload` fails.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use zte_sqm_ctl::parse::parse_mac_str;
use zte_sys::json::JsonWriter;

use crate::crypto::random_hex_token;
use crate::domains_net::{
    build_read_receipt, build_write_receipt, parse_uci_file, write_board_header, UciSection,
};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::json::{
    extract_json_bool_flex, extract_json_i64_flex, extract_json_string_array,
    extract_json_value_raw, find_json_object_raw,
};
use crate::infra::sys::{is_live_openwrt_sysroot, write_atomic_0644};
use crate::infra::uci::{format_uci_value, is_uci_truthy, UciDoc, UciDocSection};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const UCI_CONFIG_PATH: &str = "/etc/config/ferro_sec_guard";
pub const FIREWALL_UCI_PATH: &str = "/etc/config/firewall";
pub const INET_SNIPPET_PATH: &str = "/etc/nftables.d/95-ferro-lan-guard.nft";
pub const BRIDGE_SNIPPET_PATH: &str =
    "/usr/share/nftables.d/ruleset-post/95-ferro-lan-guard-bridge.nft";
pub const MAX_RATE_PPS: u32 = 10_000;
const MAX_TRUSTED_PORTS: usize = 32;
const CMD_TIMEOUT_MS: u64 = 10_000;
const SHORT_CMD_TIMEOUT_MS: u64 = 3_000;

/// Serializes concurrent POST mutations and boot-time restoration so file
/// snapshots, UCI/nft writes, `fw4 reload`, and rollback can never interleave.
static SEC_GUARD_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgConfig {
    pub ftp: bool,
    pub sip: bool,
    pub h323: bool,
    pub pptp: bool,
    pub rtsp: bool,
    pub ipsec: bool,
    pub l2tp: bool,
}

impl Default for AlgConfig {
    fn default() -> Self {
        Self {
            ftp: true,
            sip: false,
            h323: false,
            pptp: true,
            rtsp: false,
            ipsec: true,
            l2tp: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanGuardConfig {
    pub dhcp_snooping_enabled: bool,
    pub trusted_ports: Vec<String>,
    pub arp_guard_enabled: bool,
    pub arp_rate_pps: u32,
    pub dhcp_rate_pps: u32,
    pub igmp_rate_pps: u32,
    pub static_arp_from_dhcp: bool,
    pub alg: AlgConfig,
}

impl Default for LanGuardConfig {
    fn default() -> Self {
        Self {
            dhcp_snooping_enabled: false,
            trusted_ports: Vec::new(),
            arp_guard_enabled: false,
            arp_rate_pps: 0,
            dhcp_rate_pps: 0,
            igmp_rate_pps: 0,
            static_arp_from_dhcp: false,
            alg: AlgConfig::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlgKernelState {
    Loaded,
    Builtin,
    Loadable,
    Passthrough,
    Unsupported,
}

impl AlgKernelState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Builtin => "builtin",
            Self::Loadable => "loadable",
            Self::Passthrough => "passthrough",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn is_supported(self) -> bool {
        !matches!(self, Self::Unsupported)
    }

    pub fn is_ready_now(self) -> bool {
        matches!(self, Self::Loaded | Self::Builtin | Self::Passthrough)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgSupportInfo {
    pub supported: bool,
    pub state: AlgKernelState,
    pub mode: &'static str,
    pub module: &'static str,
    pub nat_loaded: bool,
}

impl AlgSupportInfo {
    pub fn is_ready_now(&self) -> bool {
        self.state.is_ready_now()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgCapabilities {
    pub ftp: AlgSupportInfo,
    pub sip: AlgSupportInfo,
    pub h323: AlgSupportInfo,
    pub pptp: AlgSupportInfo,
    pub rtsp: AlgSupportInfo,
    pub ipsec: AlgSupportInfo,
    pub l2tp: AlgSupportInfo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelGuardCapabilities {
    pub bridge_nft_supported: bool,
    pub bridge_meta_supported: bool,
    pub arp_nft_supported: bool,
    pub inet_nft_supported: bool,
    pub alg: AlgCapabilities,
}

impl KernelGuardCapabilities {
    /// True when `table bridge ferro_lan_guard` can safely scope rules to the
    /// LAN bridge via `meta ibrname` without ever affecting `br-iptv`/WAN bridges.
    pub fn can_use_scoped_bridge(&self) -> bool {
        self.bridge_nft_supported && self.bridge_meta_supported
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticArpEntry {
    pub name: String,
    pub ip: String,
    pub mac: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveGuardFamily {
    Bridge,
    InetFallback,
    Inactive,
}

impl ActiveGuardFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bridge => "bridge",
            Self::InetFallback => "inet_fallback",
            Self::Inactive => "inactive",
        }
    }
}

// ============================================================================
// Validation helpers
// ============================================================================

/// Strictly validate a Linux network interface name (IFNAMSIZ - 1 = 15 chars,
/// safe inside nftables quoted identifiers and UCI values, zero injection).
pub fn is_valid_port_name(port: &str) -> bool {
    let bytes = port.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    if port.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn validate_rate_pps(raw: i64, field: &str) -> Result<u32, String> {
    if raw < 0 || raw > i64::from(MAX_RATE_PPS) {
        return Err(format!(
            "{field} must be an integer between 0 and {MAX_RATE_PPS}"
        ));
    }
    Ok(raw as u32)
}

pub fn validate_trusted_ports(ports: &[String]) -> Result<Vec<String>, String> {
    if ports.len() > MAX_TRUSTED_PORTS {
        return Err(format!(
            "trusted_ports exceeds maximum of {MAX_TRUSTED_PORTS} interfaces"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(ports.len());
    for raw in ports {
        let p = raw.trim();
        if !is_valid_port_name(p) {
            return Err(format!(
                "invalid interface name in trusted_ports: '{}'",
                p.chars().take(24).collect::<String>()
            ));
        }
        if seen.insert(p.to_string()) {
            out.push(p.to_string());
        }
    }
    Ok(out)
}

// ============================================================================
// UCI persistence (`/etc/config/ferro_sec_guard`)
// ============================================================================

pub fn parse_config_from_sections(sections: &[UciSection]) -> LanGuardConfig {
    let mut cfg = LanGuardConfig::default();

    if let Some(sec) = sections
        .iter()
        .find(|s| s.stype == "guard" && s.name == "main")
        .or_else(|| sections.iter().find(|s| s.stype == "guard"))
    {
        cfg.dhcp_snooping_enabled = sec.opt_bool("dhcp_snooping_enabled", false);
        cfg.arp_guard_enabled = sec.opt_bool("arp_guard_enabled", false);
        cfg.static_arp_from_dhcp = sec.opt_bool("static_arp_from_dhcp", false);

        if let Some(v) = sec
            .opt("arp_rate_pps")
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            cfg.arp_rate_pps = v.min(MAX_RATE_PPS);
        }
        if let Some(v) = sec
            .opt("dhcp_rate_pps")
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            cfg.dhcp_rate_pps = v.min(MAX_RATE_PPS);
        }
        if let Some(v) = sec
            .opt("igmp_rate_pps")
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            cfg.igmp_rate_pps = v.min(MAX_RATE_PPS);
        }

        let mut raw_ports = Vec::new();
        if let Some(list) = sec.lists.get("trusted_port") {
            raw_ports.extend(list.iter().cloned());
        } else if let Some(list) = sec.lists.get("trusted_ports") {
            raw_ports.extend(list.iter().cloned());
        } else if let Some(opt_ports) = sec.opt("trusted_ports").or_else(|| sec.opt("trusted_port"))
        {
            for tok in opt_ports.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                let t = tok.trim();
                if !t.is_empty() {
                    raw_ports.push(t.to_string());
                }
            }
        }
        let mut seen = BTreeSet::new();
        for p in raw_ports {
            let trimmed = p.trim();
            if is_valid_port_name(trimmed) && seen.insert(trimmed.to_string()) {
                cfg.trusted_ports.push(trimmed.to_string());
            }
        }
    }

    if let Some(alg_sec) = sections
        .iter()
        .find(|s| s.stype == "alg" && s.name == "alg")
        .or_else(|| sections.iter().find(|s| s.stype == "alg"))
    {
        cfg.alg.ftp = alg_sec.opt_bool("ftp", cfg.alg.ftp);
        cfg.alg.sip = alg_sec.opt_bool("sip", cfg.alg.sip);
        cfg.alg.h323 = alg_sec.opt_bool("h323", cfg.alg.h323);
        cfg.alg.pptp = alg_sec.opt_bool("pptp", cfg.alg.pptp);
        cfg.alg.rtsp = alg_sec.opt_bool("rtsp", cfg.alg.rtsp);
        cfg.alg.ipsec = alg_sec.opt_bool("ipsec", cfg.alg.ipsec);
        cfg.alg.l2tp = alg_sec.opt_bool("l2tp", cfg.alg.l2tp);
    }

    cfg
}

pub fn load_config(sysroot: Option<&Path>) -> (LanGuardConfig, bool) {
    let path = resolve_in_sysroot(sysroot, UCI_CONFIG_PATH);
    let exists = path.is_file();
    let sections = parse_uci_file(&path);
    (parse_config_from_sections(&sections), exists)
}

pub fn render_uci(cfg: &LanGuardConfig) -> String {
    let b = |v: bool| if v { "1" } else { "0" };
    let mut out = String::with_capacity(512);
    out.push_str("# FerroOS LAN Security Guard & NAT ALG Configuration\n\n");
    out.push_str("config guard 'main'\n");
    out.push_str(&format!(
        "\toption dhcp_snooping_enabled '{}'\n",
        b(cfg.dhcp_snooping_enabled)
    ));
    for port in &cfg.trusted_ports {
        out.push_str(&format!("\tlist trusted_port {}\n", format_uci_value(port)));
    }
    out.push_str(&format!(
        "\toption arp_guard_enabled '{}'\n",
        b(cfg.arp_guard_enabled)
    ));
    out.push_str(&format!("\toption arp_rate_pps '{}'\n", cfg.arp_rate_pps));
    out.push_str(&format!("\toption dhcp_rate_pps '{}'\n", cfg.dhcp_rate_pps));
    out.push_str(&format!("\toption igmp_rate_pps '{}'\n", cfg.igmp_rate_pps));
    out.push_str(&format!(
        "\toption static_arp_from_dhcp '{}'\n",
        b(cfg.static_arp_from_dhcp)
    ));
    out.push_str("\nconfig alg 'alg'\n");
    out.push_str(&format!("\toption ftp '{}'\n", b(cfg.alg.ftp)));
    out.push_str(&format!("\toption sip '{}'\n", b(cfg.alg.sip)));
    out.push_str(&format!("\toption h323 '{}'\n", b(cfg.alg.h323)));
    out.push_str(&format!("\toption pptp '{}'\n", b(cfg.alg.pptp)));
    out.push_str(&format!("\toption rtsp '{}'\n", b(cfg.alg.rtsp)));
    out.push_str(&format!("\toption ipsec '{}'\n", b(cfg.alg.ipsec)));
    out.push_str(&format!("\toption l2tp '{}'\n", b(cfg.alg.l2tp)));
    out
}

// ============================================================================
// Honest kernel capability probing (`/sys/module/*`, `/proc/kallsyms`, `/lib/modules/*`)
// ============================================================================

fn read_kallsyms(sysroot: Option<&Path>) -> String {
    let path = resolve_in_sysroot(sysroot, "/proc/kallsyms");
    fs::read_to_string(path).unwrap_or_default()
}

/// Pre-parsed `/proc/kallsyms` snapshot.
///
/// The previous implementation re-scanned the whole symbol table (tens of
/// thousands of lines) once per probe and allocated `format!("[{needle}]")` for
/// every symbol × needle pair, which made the cold capability probe on the
/// router CPU take seconds. Parse the file once into an index and answer all
/// queries against it in O(1) for exact/module-tag matches and a single linear
/// prefix pass otherwise.
struct KallsymsIndex<'a> {
    symbols: Vec<&'a str>,
    exact: HashSet<&'a str>,
    modules: HashSet<&'a str>,
}

impl<'a> KallsymsIndex<'a> {
    fn parse(raw: &'a str) -> Self {
        let mut symbols = Vec::new();
        let mut exact = HashSet::new();
        let mut modules = HashSet::new();
        for line in raw.lines() {
            let mut parts = line.split_ascii_whitespace();
            let _addr = parts.next();
            let _kind = parts.next();
            let Some(sym) = parts.next() else {
                continue;
            };
            if sym.is_empty() {
                continue;
            }
            if exact.insert(sym) {
                symbols.push(sym);
            }
            if let Some(tag) = parts.next() {
                if let Some(m) = tag.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
                    if !m.is_empty() {
                        modules.insert(m);
                    }
                }
            }
        }
        Self {
            symbols,
            exact,
            modules,
        }
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// Mirrors the legacy matcher: symbol equals needle, symbol starts with
    /// needle, or the symbol belongs to the kernel module named by needle.
    fn has_any(&self, needles: &[&str]) -> bool {
        if needles.is_empty() || self.symbols.is_empty() {
            return false;
        }
        for n in needles {
            if self.exact.contains(*n) || self.modules.contains(*n) {
                return true;
            }
        }
        self.symbols
            .iter()
            .any(|sym| needles.iter().any(|n| sym.starts_with(*n)))
    }
}

fn module_loaded_in_sysfs(sysroot: Option<&Path>, module_name: &str) -> bool {
    let path = resolve_in_sysroot(sysroot, &format!("/sys/module/{module_name}"));
    path.is_dir()
}

/// One-pass index of every `.ko` file name under `/lib/modules` (depth 4).
/// Probing used to walk the module tree afresh for each of the 7 candidate
/// modules; collect the names once per probe and answer all lookups from a set.
struct DiskKoIndex {
    names: HashSet<String>,
}

impl DiskKoIndex {
    fn scan(sysroot: Option<&Path>) -> Self {
        let mut names = HashSet::new();
        let lib_mods = resolve_in_sysroot(sysroot, "/lib/modules");
        let Ok(rd) = fs::read_dir(&lib_mods) else {
            return Self { names };
        };
        let mut stack: Vec<(PathBuf, usize)> = rd.flatten().map(|e| (e.path(), 0usize)).collect();
        while let Some((p, depth)) = stack.pop() {
            if p.is_file() {
                if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                    if fname.ends_with(".ko") {
                        names.insert(fname.to_string());
                    }
                }
            } else if depth < 4 && p.is_dir() {
                if let Ok(sub) = fs::read_dir(&p) {
                    for ent in sub.flatten() {
                        stack.push((ent.path(), depth + 1));
                    }
                }
            }
        }
        Self { names }
    }

    fn contains(&self, module_name: &str) -> bool {
        self.names.contains(&format!("{module_name}.ko"))
    }
}

fn probe_ct_helper(
    sysroot: Option<&Path>,
    kallsyms: &KallsymsIndex<'_>,
    kos: &DiskKoIndex,
    ct_mod: &'static str,
    nat_mod: &'static str,
    ct_syms: &[&str],
    nat_syms: &[&str],
) -> AlgSupportInfo {
    let ct_sysfs = module_loaded_in_sysfs(sysroot, ct_mod);
    let ct_ksym = kallsyms.has_any(ct_syms);
    let nat_sysfs = module_loaded_in_sysfs(sysroot, nat_mod);
    let nat_ksym = kallsyms.has_any(nat_syms);
    let nat_loaded = nat_sysfs || nat_ksym;

    let state = if ct_sysfs {
        AlgKernelState::Loaded
    } else if ct_ksym {
        AlgKernelState::Builtin
    } else if kos.contains(ct_mod) {
        AlgKernelState::Loadable
    } else {
        AlgKernelState::Unsupported
    };

    AlgSupportInfo {
        supported: state.is_supported(),
        state,
        mode: "ct_helper",
        module: ct_mod,
        nat_loaded,
    }
}

/// Live kernel capability probing reads `/proc/kallsyms`, stats `/sys/module/*`
/// and walks `/lib/modules/*`. Cache the result for live sysroot so opening the
/// LAN Guard / ALG tabs (or repeated firewall page refreshes) never blocks on a
/// fresh probe. Static module availability never changes at runtime; the only
/// mutable part (`loaded` vs `loadable`) changes after `modprobe`, and every
/// write path invalidates the cache explicitly. A cold probe is also serialized
/// so concurrent requests share one scan instead of repeating it.
/// Test sysroots (`Some(path)`) always probe fresh to keep unit tests isolated.
const KERNEL_CAPS_CACHE_TTL: Duration = Duration::from_secs(3600);
static KERNEL_CAPS_CACHE: Mutex<Option<(Instant, KernelGuardCapabilities)>> = Mutex::new(None);
static KERNEL_CAPS_PROBE_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn invalidate_kernel_caps_cache() {
    if let Ok(mut guard) = KERNEL_CAPS_CACHE.lock() {
        *guard = None;
    }
}

fn cached_kernel_caps_fresh() -> Option<KernelGuardCapabilities> {
    let now = Instant::now();
    let guard = KERNEL_CAPS_CACHE.lock().ok()?;
    if let Some((ts, ref caps)) = *guard {
        if now.saturating_duration_since(ts) < KERNEL_CAPS_CACHE_TTL {
            return Some(caps.clone());
        }
    }
    None
}

pub fn probe_kernel_capabilities(sysroot: Option<&Path>) -> KernelGuardCapabilities {
    if sysroot.is_none() {
        if let Some(caps) = cached_kernel_caps_fresh() {
            return caps;
        }
        let _probe_guard = KERNEL_CAPS_PROBE_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(caps) = cached_kernel_caps_fresh() {
            return caps;
        }
    }
    let caps = probe_kernel_capabilities_uncached(sysroot);
    if sysroot.is_none() {
        if let Ok(mut guard) = KERNEL_CAPS_CACHE.lock() {
            *guard = Some((Instant::now(), caps.clone()));
        }
    }
    caps
}

fn probe_kernel_capabilities_uncached(sysroot: Option<&Path>) -> KernelGuardCapabilities {
    let kallsyms_raw = read_kallsyms(sysroot);
    let kallsyms = KallsymsIndex::parse(&kallsyms_raw);
    let kos = DiskKoIndex::scan(sysroot);

    let inet_nft_supported = module_loaded_in_sysfs(sysroot, "nf_tables")
        || kallsyms.has_any(&["nft_register_expr", "nf_tables"])
        || resolve_in_sysroot(sysroot, "/usr/sbin/nft").exists()
        || resolve_in_sysroot(sysroot, "/etc/nftables.d").is_dir();

    let bridge_meta_supported = module_loaded_in_sysfs(sysroot, "nft_meta_bridge")
        || kallsyms.has_any(&["nft_meta_bridge", "nft_bridge_meta"])
        || kos.contains("nft_meta_bridge");

    let bridge_nft_supported = bridge_meta_supported
        || module_loaded_in_sysfs(sysroot, "nf_tables_bridge")
        || kallsyms.has_any(&[
            "nft_do_chain_bridge",
            "nft_chain_filter_bridge",
            "nf_tables_bridge",
        ])
        || kos.contains("nf_tables_bridge");

    let arp_nft_supported = inet_nft_supported
        && (kallsyms_raw.is_empty()
            || kallsyms.has_any(&["nft_do_chain_arp", "nft_chain_filter_arp"])
            || module_loaded_in_sysfs(sysroot, "nf_tables"));

    let passthrough_state = if inet_nft_supported {
        AlgKernelState::Passthrough
    } else {
        AlgKernelState::Unsupported
    };

    let alg = AlgCapabilities {
        ftp: probe_ct_helper(
            sysroot,
            &kallsyms,
            &kos,
            "nf_conntrack_ftp",
            "nf_nat_ftp",
            &["nf_conntrack_ftp", "nf_ct_ftp_init", "nf_nat_ftp_hook"],
            &["nf_nat_ftp", "nf_nat_ftp_init"],
        ),
        sip: probe_ct_helper(
            sysroot,
            &kallsyms,
            &kos,
            "nf_conntrack_sip",
            "nf_nat_sip",
            &["nf_conntrack_sip", "ct_sip_parse", "nf_nat_sip_hooks"],
            &["nf_nat_sip", "nf_nat_sip_init"],
        ),
        h323: probe_ct_helper(
            sysroot,
            &kallsyms,
            &kos,
            "nf_conntrack_h323",
            "nf_nat_h323",
            &["nf_conntrack_h323", "nf_conntrack_h323_init", "nat_h245_hook"],
            &["nf_nat_h323", "nf_nat_h323_init"],
        ),
        pptp: probe_ct_helper(
            sysroot,
            &kallsyms,
            &kos,
            "nf_conntrack_pptp",
            "nf_nat_pptp",
            &["nf_conntrack_pptp", "nf_conntrack_pptp_init", "nf_nat_pptp_hook"],
            &["nf_nat_pptp", "nf_nat_pptp_init"],
        ),
        rtsp: probe_ct_helper(
            sysroot,
            &kallsyms,
            &kos,
            "nf_conntrack_rtsp",
            "nf_nat_rtsp",
            &["nf_conntrack_rtsp", "nf_conntrack_rtsp_init"],
            &["nf_nat_rtsp", "nf_nat_rtsp_init"],
        ),
        ipsec: AlgSupportInfo {
            supported: passthrough_state.is_supported(),
            state: passthrough_state,
            mode: "passthrough",
            module: "nf_tables",
            nat_loaded: passthrough_state.is_supported(),
        },
        l2tp: AlgSupportInfo {
            supported: passthrough_state.is_supported(),
            state: passthrough_state,
            mode: "passthrough",
            module: "nf_tables",
            nat_loaded: passthrough_state.is_supported(),
        },
    };

    KernelGuardCapabilities {
        bridge_nft_supported,
        bridge_meta_supported,
        arp_nft_supported,
        inet_nft_supported,
        alg,
    }
}

pub fn resolve_lan_device(sysroot: Option<&Path>) -> String {
    let sections = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    if let Some(lan) = sections
        .iter()
        .find(|s| s.stype == "interface" && s.name == "lan")
    {
        if let Some(dev) = lan.opt("device").or_else(|| lan.opt("ifname")) {
            let trimmed = dev.trim();
            if is_valid_port_name(trimmed) {
                return trimmed.to_string();
            }
        }
    }
    "br-lan".to_string()
}

/// Derive the underlying Linux bridge master device name for `meta ibrname`
/// and `/sys/class/net/<bridge>/brif` (e.g. `br-lan.1` -> `br-lan`).
pub fn resolve_lan_bridge_device(lan_dev: &str) -> String {
    let base = lan_dev.split('.').next().unwrap_or(lan_dev).trim();
    if is_valid_port_name(base) {
        base.to_string()
    } else {
        "br-lan".to_string()
    }
}

pub fn discover_lan_bridge_ports(sysroot: Option<&Path>, lan_dev: &str) -> Vec<String> {
    let bridge_dev = resolve_lan_bridge_device(lan_dev);
    let mut ports = BTreeSet::new();
    let brif = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{bridge_dev}/brif"));
    if let Ok(rd) = fs::read_dir(&brif) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if is_valid_port_name(name) {
                    ports.insert(name.to_string());
                }
            }
        }
    }
    if ports.is_empty() {
        let sections = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
        for sec in &sections {
            if sec.stype == "device" && sec.opt("name") == Some(bridge_dev.as_str()) {
                if let Some(list) = sec.lists.get("ports") {
                    for p in list {
                        let t = p.trim();
                        if is_valid_port_name(t) {
                            ports.insert(t.to_string());
                        }
                    }
                }
            }
        }
    }
    ports.into_iter().collect()
}

/// Collect validated unicast IPv4 + MAC static lease entries from `/etc/config/dhcp`.
pub fn collect_dhcp_static_arp_entries(sysroot: Option<&Path>) -> Vec<StaticArpEntry> {
    let sections = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    let mut seen_ip = BTreeSet::new();
    let mut out = Vec::new();
    for sec in sections.iter().filter(|s| s.stype == "host") {
        let Some(ip_raw) = sec.opt("ip").map(str::trim) else {
            continue;
        };
        let Ok(ipv4) = ip_raw.parse::<Ipv4Addr>() else {
            continue;
        };
        if ipv4.is_unspecified()
            || ipv4.is_loopback()
            || ipv4.is_multicast()
            || ipv4.is_broadcast()
        {
            continue;
        }
        let mac_candidates: Vec<&str> = if let Some(list) = sec.lists.get("mac") {
            list.iter().map(|s| s.as_str()).collect()
        } else if let Some(m) = sec.opt("mac") {
            vec![m]
        } else {
            continue;
        };
        let mut valid_mac: Option<String> = None;
        for cand in mac_candidates {
            if let Some(bytes) = parse_mac_str(cand.trim()) {
                let is_zero = bytes == [0u8; 6];
                let is_bcast = bytes == [0xffu8; 6];
                let is_mcast = (bytes[0] & 0x01) != 0;
                if !is_zero && !is_bcast && !is_mcast {
                    valid_mac = Some(format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
                    ));
                    break;
                }
            }
        }
        let Some(mac) = valid_mac else {
            continue;
        };
        let ip_str = ipv4.to_string();
        if !seen_ip.insert(ip_str.clone()) {
            continue;
        }
        let name = sec
            .opt("name")
            .unwrap_or("")
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect::<String>();
        out.push(StaticArpEntry {
            name,
            ip: ip_str,
            mac,
        });
    }
    out
}

pub fn active_guard_family(cfg: &LanGuardConfig, caps: &KernelGuardCapabilities) -> ActiveGuardFamily {
    let need_l2 = cfg.dhcp_snooping_enabled || (cfg.arp_guard_enabled && cfg.arp_rate_pps > 0);
    if !need_l2 {
        ActiveGuardFamily::Inactive
    } else if caps.can_use_scoped_bridge() {
        ActiveGuardFamily::Bridge
    } else {
        ActiveGuardFamily::InetFallback
    }
}

pub fn collect_warnings(cfg: &LanGuardConfig, caps: &KernelGuardCapabilities) -> Vec<String> {
    let mut warnings = Vec::new();
    let alg_checks: [(&str, bool, &AlgSupportInfo); 7] = [
        ("ftp", cfg.alg.ftp, &caps.alg.ftp),
        ("sip", cfg.alg.sip, &caps.alg.sip),
        ("h323", cfg.alg.h323, &caps.alg.h323),
        ("pptp", cfg.alg.pptp, &caps.alg.pptp),
        ("rtsp", cfg.alg.rtsp, &caps.alg.rtsp),
        ("ipsec", cfg.alg.ipsec, &caps.alg.ipsec),
        ("l2tp", cfg.alg.l2tp, &caps.alg.l2tp),
    ];
    for (name, enabled, info) in alg_checks {
        if enabled && !info.supported {
            warnings.push(format!(
                "ALG '{}' enabled in config but kernel helper '{}' is unavailable (rule skipped)",
                name, info.module
            ));
        }
    }
    if cfg.dhcp_snooping_enabled && !caps.can_use_scoped_bridge() {
        warnings.push(
            "bridge nftables / nft_meta_bridge unavailable; DHCP snooping running in inet fallback mode (per-port trusted_ports ignored)"
                .to_string(),
        );
    }
    if cfg.arp_guard_enabled
        && cfg.arp_rate_pps > 0
        && !caps.can_use_scoped_bridge()
        && !caps.arp_nft_supported
    {
        warnings.push(
            "neither bridge nor arp nftables available; ARP flood rate limit skipped".to_string(),
        );
    }
    warnings
}

// ============================================================================
// Deterministic nftables snippet generation
// ============================================================================

fn format_port_set(ports: &[String]) -> String {
    let joined = ports
        .iter()
        .map(|p| format!("\"{p}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{ {joined} }}")
}

/// Render `/etc/nftables.d/95-ferro-lan-guard.nft` (included by `fw4` INSIDE `table inet fw4`).
///
/// Contains strictly table-scoped declarations (`ct helper`, `chain`) so `fw4 reload`
/// and reboot restoration always parse cleanly without nested-table syntax errors.
pub fn render_inet_nft_snippet(
    cfg: &LanGuardConfig,
    caps: &KernelGuardCapabilities,
    lan_dev: &str,
) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("# FerroOS LAN Security Guard & NAT ALG (fw4 table inet snippet)\n");
    out.push_str("# Managed by ferro-apid (/etc/config/ferro_sec_guard) — auto-loaded on fw4 reload & boot.\n\n");

    let ftp_active = cfg.alg.ftp && caps.alg.ftp.is_ready_now();
    let sip_active = cfg.alg.sip && caps.alg.sip.is_ready_now();
    let h323_active = cfg.alg.h323 && caps.alg.h323.is_ready_now();
    let pptp_active = cfg.alg.pptp && caps.alg.pptp.is_ready_now();
    let rtsp_active = cfg.alg.rtsp && caps.alg.rtsp.is_ready_now();

    if cfg.alg.ftp && !ftp_active {
        out.push_str("# ALG ftp requested but kernel helper nf_conntrack_ftp unavailable (skipped)\n");
    }
    if cfg.alg.sip && !sip_active {
        out.push_str("# ALG sip requested but kernel helper nf_conntrack_sip unavailable (skipped)\n");
    }
    if cfg.alg.h323 && !h323_active {
        out.push_str("# ALG h323 requested but kernel helper nf_conntrack_h323 unavailable (skipped)\n");
    }
    if cfg.alg.pptp && !pptp_active {
        out.push_str("# ALG pptp requested but kernel helper nf_conntrack_pptp unavailable (skipped)\n");
    }
    if cfg.alg.rtsp && !rtsp_active {
        out.push_str("# ALG rtsp requested but kernel helper nf_conntrack_rtsp unavailable (skipped)\n");
    }

    if ftp_active {
        out.push_str("ct helper ferro_alg_ftp {\n\ttype \"ftp\" protocol tcp;\n\tl3proto ip;\n}\n");
    }
    if sip_active {
        out.push_str(
            "ct helper ferro_alg_sip_udp {\n\ttype \"sip\" protocol udp;\n\tl3proto ip;\n}\n",
        );
        out.push_str(
            "ct helper ferro_alg_sip_tcp {\n\ttype \"sip\" protocol tcp;\n\tl3proto ip;\n}\n",
        );
    }
    if h323_active {
        out.push_str(
            "ct helper ferro_alg_h323_ras {\n\ttype \"RAS\" protocol udp;\n\tl3proto ip;\n}\n",
        );
        out.push_str(
            "ct helper ferro_alg_h323_q931 {\n\ttype \"Q.931\" protocol tcp;\n\tl3proto ip;\n}\n",
        );
    }
    if pptp_active {
        out.push_str(
            "ct helper ferro_alg_pptp {\n\ttype \"pptp\" protocol tcp;\n\tl3proto ip;\n}\n",
        );
    }
    if rtsp_active {
        out.push_str(
            "ct helper ferro_alg_rtsp {\n\ttype \"rtsp\" protocol tcp;\n\tl3proto ip;\n}\n",
        );
    }

    let any_ct_helper = ftp_active || sip_active || h323_active || pptp_active || rtsp_active;
    if any_ct_helper {
        let emit_helper_rules = |buf: &mut String| {
            if ftp_active {
                buf.push_str(
                    "\tmeta nfproto ipv4 tcp dport 21 ct helper set \"ferro_alg_ftp\" comment \"ferro-alg-ftp\"\n",
                );
            }
            if sip_active {
                buf.push_str(
                    "\tmeta nfproto ipv4 udp dport 5060 ct helper set \"ferro_alg_sip_udp\" comment \"ferro-alg-sip-udp\"\n",
                );
                buf.push_str(
                    "\tmeta nfproto ipv4 tcp dport 5060 ct helper set \"ferro_alg_sip_tcp\" comment \"ferro-alg-sip-tcp\"\n",
                );
            }
            if h323_active {
                buf.push_str(
                    "\tmeta nfproto ipv4 udp dport 1719 ct helper set \"ferro_alg_h323_ras\" comment \"ferro-alg-h323-ras\"\n",
                );
                buf.push_str(
                    "\tmeta nfproto ipv4 tcp dport 1720 ct helper set \"ferro_alg_h323_q931\" comment \"ferro-alg-h323-q931\"\n",
                );
            }
            if pptp_active {
                buf.push_str(
                    "\tmeta nfproto ipv4 tcp dport 1723 ct helper set \"ferro_alg_pptp\" comment \"ferro-alg-pptp\"\n",
                );
            }
            if rtsp_active {
                buf.push_str(
                    "\tmeta nfproto ipv4 tcp dport 554 ct helper set \"ferro_alg_rtsp\" comment \"ferro-alg-rtsp\"\n",
                );
            }
        };

        out.push_str("\nchain ferro_lan_guard_alg_prerouting {\n");
        out.push_str("\ttype filter hook prerouting priority -150; policy accept;\n");
        emit_helper_rules(&mut out);
        out.push_str("}\n");

        out.push_str("\nchain ferro_lan_guard_alg_output {\n");
        out.push_str("\ttype filter hook output priority -150; policy accept;\n");
        emit_helper_rules(&mut out);
        out.push_str("}\n");
    }

    // Input & Forward guard chains (DHCP/IGMP flood rate limits, inet DHCP snooping fallback,
    // and IPsec/L2TP LAN-to-WAN passthrough policy).
    let inet_dhcp_snoop = cfg.dhcp_snooping_enabled && !caps.can_use_scoped_bridge();
    let has_in_rules = inet_dhcp_snoop || cfg.dhcp_rate_pps > 0 || cfg.igmp_rate_pps > 0;
    if has_in_rules {
        out.push_str("\nchain ferro_lan_guard_input {\n");
        out.push_str("\ttype filter hook input priority -10; policy accept;\n");
        if inet_dhcp_snoop {
            out.push_str(&format!(
                "\tiifname \"{lan_dev}\" udp sport 67 drop comment \"ferro-dhcp-snooping-inet-fallback\"\n"
            ));
        }
        if cfg.dhcp_rate_pps > 0 {
            out.push_str(&format!(
                "\tiifname \"{lan_dev}\" udp dport {{ 67, 68 }} limit rate over {}/second drop comment \"ferro-dhcp-flood\"\n",
                cfg.dhcp_rate_pps
            ));
        }
        if cfg.igmp_rate_pps > 0 {
            out.push_str(&format!(
                "\tiifname \"{lan_dev}\" ip protocol igmp limit rate over {}/second drop comment \"ferro-igmp-flood\"\n",
                cfg.igmp_rate_pps
            ));
        }
        out.push_str("}\n");
    }

    out.push_str("\nchain ferro_lan_guard_forward {\n");
    out.push_str("\ttype filter hook forward priority -10; policy accept;\n");
    if inet_dhcp_snoop {
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" udp sport 67 drop comment \"ferro-dhcp-snooping-inet-fallback\"\n"
        ));
    }
    if cfg.dhcp_rate_pps > 0 {
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" udp dport {{ 67, 68 }} limit rate over {}/second drop comment \"ferro-dhcp-flood\"\n",
            cfg.dhcp_rate_pps
        ));
    }
    if cfg.igmp_rate_pps > 0 {
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" ip protocol igmp limit rate over {}/second drop comment \"ferro-igmp-flood\"\n",
            cfg.igmp_rate_pps
        ));
    }
    if !cfg.alg.ipsec {
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" meta l4proto {{ esp, ah }} drop comment \"ferro-alg-block-ipsec\"\n"
        ));
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" udp dport {{ 500, 4500 }} drop comment \"ferro-alg-block-ipsec-ike\"\n"
        ));
    } else {
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" meta l4proto {{ esp, ah }} accept comment \"ferro-alg-ipsec-passthrough\"\n"
        ));
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" udp dport {{ 500, 4500 }} accept comment \"ferro-alg-ipsec-ike-passthrough\"\n"
        ));
    }
    if !cfg.alg.l2tp {
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" udp dport 1701 drop comment \"ferro-alg-block-l2tp\"\n"
        ));
    } else {
        out.push_str(&format!(
            "\tiifname \"{lan_dev}\" udp dport 1701 accept comment \"ferro-alg-l2tp-passthrough\"\n"
        ));
    }
    out.push_str("}\n");

    out
}

/// Render `/usr/share/nftables.d/ruleset-post/95-ferro-lan-guard-bridge.nft`
/// (loaded by `fw4` OUTSIDE `table inet fw4` at top-level ruleset scope).
///
/// Returns `None` when neither DHCP Snooping nor ARP Flood Guard requires a
/// bridge or ARP family table.
pub fn render_bridge_nft_snippet(
    cfg: &LanGuardConfig,
    caps: &KernelGuardCapabilities,
    lan_dev: &str,
) -> Option<String> {
    let want_snoop = cfg.dhcp_snooping_enabled;
    let want_arp = cfg.arp_guard_enabled && cfg.arp_rate_pps > 0;
    if !want_snoop && !want_arp {
        return None;
    }

    if caps.can_use_scoped_bridge() {
        let bridge_dev = resolve_lan_bridge_device(lan_dev);
        let mut out = String::with_capacity(1024);
        out.push_str("# FerroOS LAN Security Guard — Bridge Table (fw4 ruleset-post)\n");
        out.push_str("# Hooks input & forward ONLY so router local dnsmasq output is NEVER blocked.\n");
        out.push_str("table bridge ferro_lan_guard\n");
        out.push_str("flush table bridge ferro_lan_guard\n\n");
        out.push_str("table bridge ferro_lan_guard {\n");

        let emit_rules = |buf: &mut String| {
            // Strictly scope to the LAN bridge master so br-iptv / br-wan-bridge are never affected.
            buf.push_str(&format!("\t\tmeta ibrname != \"{bridge_dev}\" return\n"));
            if want_snoop {
                if cfg.trusted_ports.is_empty() {
                    buf.push_str(
                        "\t\tether type ip udp sport 67 drop comment \"ferro-dhcp-snooping-rogue-server\"\n",
                    );
                    buf.push_str(
                        "\t\tvlan type ip udp sport 67 drop comment \"ferro-dhcp-snooping-rogue-server-vlan\"\n",
                    );
                } else {
                    let set_expr = format_port_set(&cfg.trusted_ports);
                    buf.push_str(&format!(
                        "\t\tiifname != {set_expr} ether type ip udp sport 67 drop comment \"ferro-dhcp-snooping-rogue-server\"\n"
                    ));
                    buf.push_str(&format!(
                        "\t\tiifname != {set_expr} vlan type ip udp sport 67 drop comment \"ferro-dhcp-snooping-rogue-server-vlan\"\n"
                    ));
                }
            }
            if want_arp {
                buf.push_str(&format!(
                    "\t\tether type arp limit rate over {}/second drop comment \"ferro-arp-flood\"\n",
                    cfg.arp_rate_pps
                ));
                buf.push_str(&format!(
                    "\t\tvlan type arp limit rate over {}/second drop comment \"ferro-arp-flood-vlan\"\n",
                    cfg.arp_rate_pps
                ));
            }
        };

        out.push_str("\tchain input {\n");
        out.push_str("\t\ttype filter hook input priority -200; policy accept;\n");
        emit_rules(&mut out);
        out.push_str("\t}\n\n");

        out.push_str("\tchain forward {\n");
        out.push_str("\t\ttype filter hook forward priority -200; policy accept;\n");
        emit_rules(&mut out);
        out.push_str("\t}\n");
        out.push_str("}\n");
        return Some(out);
    }

    if want_arp && caps.arp_nft_supported {
        let mut out = String::with_capacity(512);
        out.push_str("# FerroOS LAN Security Guard — ARP Table Fallback (fw4 ruleset-post)\n");
        out.push_str("table arp ferro_lan_guard_arp\n");
        out.push_str("flush table arp ferro_lan_guard_arp\n\n");
        out.push_str("table arp ferro_lan_guard_arp {\n");
        out.push_str("\tchain input {\n");
        out.push_str("\t\ttype filter hook input priority 0; policy accept;\n");
        out.push_str(&format!(
            "\t\tiifname \"{lan_dev}\" limit rate over {}/second drop comment \"ferro-arp-flood-fallback\"\n",
            cfg.arp_rate_pps
        ));
        out.push_str("\t}\n");
        out.push_str("}\n");
        return Some(out);
    }

    None
}

// ============================================================================
// Live system operations (strictly gated behind `is_live_openwrt_sysroot`)
// ============================================================================

fn find_bin(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).exists())
}

fn modprobe_alg_live(cfg: &LanGuardConfig, caps: &KernelGuardCapabilities) {
    let Some(modprobe) = find_bin(&["/sbin/modprobe", "/usr/sbin/modprobe"]) else {
        return;
    };
    let pairs: [(bool, &AlgSupportInfo, &str, &str); 5] = [
        (cfg.alg.ftp, &caps.alg.ftp, "nf_conntrack_ftp", "nf_nat_ftp"),
        (cfg.alg.sip, &caps.alg.sip, "nf_conntrack_sip", "nf_nat_sip"),
        (cfg.alg.h323, &caps.alg.h323, "nf_conntrack_h323", "nf_nat_h323"),
        (cfg.alg.pptp, &caps.alg.pptp, "nf_conntrack_pptp", "nf_nat_pptp"),
        (cfg.alg.rtsp, &caps.alg.rtsp, "nf_conntrack_rtsp", "nf_nat_rtsp"),
    ];
    for (enabled, info, ct_mod, nat_mod) in pairs {
        if enabled && info.state == AlgKernelState::Loadable {
            let _ = crate::live_hw::run_cmd_capture_timeout(modprobe, &[ct_mod], SHORT_CMD_TIMEOUT_MS);
            let _ = crate::live_hw::run_cmd_capture_timeout(modprobe, &[nat_mod], SHORT_CMD_TIMEOUT_MS);
        }
    }
}

fn modprobe_bridge_meta_live(sysroot: Option<&Path>) {
    if module_loaded_in_sysfs(sysroot, "nft_meta_bridge") {
        return;
    }
    if let Some(modprobe) = find_bin(&["/sbin/modprobe", "/usr/sbin/modprobe"]) {
        let _ = crate::live_hw::run_cmd_capture_timeout(
            modprobe,
            &["nft_meta_bridge"],
            SHORT_CMD_TIMEOUT_MS,
        );
    }
}

/// Losslessly ensure `/etc/config/firewall` disables `fw4` automatic conntrack
/// helper assignment (`option auto_helper '0'` in `config defaults` and any
/// zone that explicitly enabled `auto_helper`), so ALG toggles in
/// `95-ferro-lan-guard.nft` are the single authoritative source of truth and
/// disabled ALGs (such as SIP ALG) are never silently forced ON by `fw4`.
///
/// Returns `(changed, prev_bytes)` for atomic rollback on downstream error.
pub fn ensure_firewall_auto_helper_disabled(
    sysroot: Option<&Path>,
    live: bool,
) -> Result<(bool, Option<Vec<u8>>), String> {
    if live {
        let _ = fs::write("/proc/sys/net/netfilter/nf_conntrack_helper", b"0\n");
    }
    let fw_path = resolve_in_sysroot(sysroot, FIREWALL_UCI_PATH);
    let Ok(raw) = fs::read_to_string(&fw_path) else {
        return Ok((false, None));
    };
    let mut doc = UciDoc::parse(&raw);
    let mut changed = false;

    if let Some(def) = doc.sections.iter_mut().find(|s| s.stype == "defaults") {
        if def.get_option("auto_helper") != Some("0") {
            def.set_option("auto_helper", "0");
            changed = true;
        }
    } else {
        let mut def = UciDocSection::new_unnamed("defaults");
        def.set_option("auto_helper", "0");
        doc.sections.insert(0, def);
        changed = true;
    }

    for sec in doc.sections.iter_mut().filter(|s| s.stype == "zone") {
        if is_uci_truthy(sec.get_option("auto_helper")) {
            sec.set_option("auto_helper", "0");
            changed = true;
        }
    }

    if !changed {
        return Ok((false, Some(raw.into_bytes())));
    }

    let prev = raw.into_bytes();
    let rendered = doc.render();
    write_atomic_0644(&fw_path, &rendered)?;
    Ok((true, Some(prev)))
}

/// Count how many configured static DHCP lease entries are actually present as
/// `PERMANENT` (`0x6`) entries in the kernel neighbor/ARP table right now.
pub fn count_permanent_arp_neighbors(
    sysroot: Option<&Path>,
    lan_dev: &str,
    entries: &[StaticArpEntry],
) -> usize {
    if entries.is_empty() {
        return 0;
    }
    let wanted: BTreeSet<(&str, &str)> = entries
        .iter()
        .map(|e| (e.ip.as_str(), e.mac.as_str()))
        .collect();

    if is_live_openwrt_sysroot(sysroot) {
        if let Some(ip_bin) = find_bin(&["/sbin/ip", "/usr/sbin/ip"]) {
            if let Ok((0, stdout, _)) = crate::live_hw::run_cmd_capture_timeout(
                ip_bin,
                &["neigh", "show", "dev", lan_dev, "nud", "permanent"],
                SHORT_CMD_TIMEOUT_MS,
            ) {
                let mut matched = BTreeSet::new();
                for line in stdout.lines() {
                    let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                    if toks.is_empty() {
                        continue;
                    }
                    let ip = toks[0];
                    if let Some(ll_pos) = toks.iter().position(|&t| t == "lladdr") {
                        if let Some(&mac_raw) = toks.get(ll_pos + 1) {
                            let mac_lc = mac_raw.to_ascii_lowercase();
                            if wanted.contains(&(ip, mac_lc.as_str())) {
                                matched.insert(ip.to_string());
                            }
                        }
                    }
                }
                return matched.len();
            }
        }
    }

    // Sysroot / fallback observation via `/proc/net/arp` (flags bit 0x4 = ATF_PERM).
    let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
    let Ok(raw) = fs::read_to_string(&arp_path) else {
        return 0;
    };
    let mut matched = BTreeSet::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_ascii_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let ip = cols[0];
        let flags_hex = cols[2].trim_start_matches("0x").trim_start_matches("0X");
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        let mac_lc = cols[3].to_ascii_lowercase();
        let dev = cols[5];
        if (flags & 0x4) != 0 && dev == lan_dev && wanted.contains(&(ip, mac_lc.as_str())) {
            matched.insert(ip.to_string());
        }
    }
    matched.len()
}

fn run_nft_check_content(content: &str, tag: &str) -> Result<(), String> {
    let Some(nft) = find_bin(&["/usr/sbin/nft", "/sbin/nft"]) else {
        return Err("nft binary not found on live system".to_string());
    };
    let tmp = PathBuf::from(format!(
        "/tmp/.ferro-lan-guard-{tag}-{}-{}.nft",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    write_atomic_0644(&tmp, content)?;
    let tmp_str = tmp.to_string_lossy().to_string();
    let res = crate::live_hw::run_cmd_capture_timeout(nft, &["-c", "-f", &tmp_str], CMD_TIMEOUT_MS);
    let _ = fs::remove_file(&tmp);
    match res {
        Ok((0, _, _)) => Ok(()),
        Ok((code, stdout, stderr)) => {
            let msg = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            Err(format!("nft -c -f failed (exit {code}): {msg}"))
        }
        Err(e) => Err(format!("nft -c -f exec failed: {e}")),
    }
}

fn check_inet_snippet_live(snippet: &str) -> Result<(), String> {
    let mut wrapped = String::with_capacity(snippet.len() + 64);
    wrapped.push_str("table inet ferro_lan_guard_dryrun {\n");
    wrapped.push_str(snippet);
    wrapped.push_str("\n}\n");
    run_nft_check_content(&wrapped, "inet")
}

fn reload_firewall_live() -> Result<(), String> {
    if Path::new("/etc/init.d/firewall").exists() {
        let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
            "/etc/init.d/firewall",
            &["reload"],
            CMD_TIMEOUT_MS,
        )?;
        if code != 0 {
            return Err(format!(
                "/etc/init.d/firewall reload exited {code}: {}",
                stderr.trim()
            ));
        }
        return Ok(());
    }
    if let Some(fw4) = find_bin(&["/sbin/fw4", "/usr/sbin/fw4"]) {
        let (code, _, stderr) =
            crate::live_hw::run_cmd_capture_timeout(fw4, &["reload"], CMD_TIMEOUT_MS)?;
        if code != 0 {
            return Err(format!("fw4 reload exited {code}: {}", stderr.trim()));
        }
    }
    Ok(())
}

fn cleanup_stale_bridge_tables_live() {
    if let Some(nft) = find_bin(&["/usr/sbin/nft", "/sbin/nft"]) {
        let _ = crate::live_hw::run_cmd_capture_timeout(
            nft,
            &["delete", "table", "bridge", "ferro_lan_guard"],
            SHORT_CMD_TIMEOUT_MS,
        );
        let _ = crate::live_hw::run_cmd_capture_timeout(
            nft,
            &["delete", "table", "arp", "ferro_lan_guard_arp"],
            SHORT_CMD_TIMEOUT_MS,
        );
    }
}

fn apply_static_arp_live(
    enable: bool,
    entries: &[StaticArpEntry],
    lan_dev: &str,
) -> (usize, Vec<String>) {
    let mut applied = 0usize;
    let mut errs = Vec::new();
    let Some(ip_bin) = find_bin(&["/sbin/ip", "/usr/sbin/ip"]) else {
        if enable && !entries.is_empty() {
            errs.push("ip binary not found; unable to apply static ARP neighbors".to_string());
        }
        return (0, errs);
    };
    for ent in entries {
        let args: [&str; 8] = if enable {
            [
                "neigh",
                "replace",
                &ent.ip,
                "lladdr",
                &ent.mac,
                "dev",
                lan_dev,
                "nud",
            ]
        } else {
            [
                "neigh",
                "change",
                &ent.ip,
                "lladdr",
                &ent.mac,
                "dev",
                lan_dev,
                "nud",
            ]
        };
        let state = if enable { "permanent" } else { "reachable" };
        let full_args = [
            args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7], state,
        ];
        match crate::live_hw::run_cmd_capture_timeout(ip_bin, &full_args, SHORT_CMD_TIMEOUT_MS) {
            Ok((0, _, _)) => applied += 1,
            Ok((code, _, stderr)) => {
                if enable {
                    errs.push(format!(
                        "ip neigh replace {} failed (exit {code}): {}",
                        ent.ip,
                        stderr.trim()
                    ));
                }
            }
            Err(e) => {
                if enable {
                    errs.push(format!("ip neigh replace {} error: {e}", ent.ip));
                }
            }
        }
    }
    (applied, errs)
}

fn restore_file_snapshot(path: &Path, prev: Option<Vec<u8>>) {
    match prev {
        Some(bytes) => {
            if let Ok(s) = std::str::from_utf8(&bytes) {
                let _ = write_atomic_0644(path, s);
            } else {
                let _ = fs::write(path, bytes);
            }
        }
        None => {
            let _ = fs::remove_file(path);
        }
    }
}

// ============================================================================
// JSON request parser & response serializer
// ============================================================================

fn parse_rate_field(body: &str, key: &str, current: u32) -> Result<u32, String> {
    if extract_json_value_raw(body, key).is_none() {
        return Ok(current);
    }
    let Some(v) = extract_json_i64_flex(body, key) else {
        return Err(format!("{key} must be an integer between 0 and {MAX_RATE_PPS}"));
    };
    validate_rate_pps(v, key)
}

fn parse_bool_field(body: &str, key: &str, current: bool) -> Result<bool, String> {
    if extract_json_value_raw(body, key).is_none() {
        return Ok(current);
    }
    extract_json_bool_flex(body, key).ok_or_else(|| format!("{key} must be a boolean"))
}

pub fn parse_post_payload(body: &str, current: &LanGuardConfig) -> Result<LanGuardConfig, String> {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("request body must be a JSON object".to_string());
    }

    let mut next = current.clone();
    next.dhcp_snooping_enabled =
        parse_bool_field(trimmed, "dhcp_snooping_enabled", next.dhcp_snooping_enabled)?;
    next.arp_guard_enabled =
        parse_bool_field(trimmed, "arp_guard_enabled", next.arp_guard_enabled)?;
    next.static_arp_from_dhcp =
        parse_bool_field(trimmed, "static_arp_from_dhcp", next.static_arp_from_dhcp)?;

    next.arp_rate_pps = parse_rate_field(trimmed, "arp_rate_pps", next.arp_rate_pps)?;
    next.dhcp_rate_pps = parse_rate_field(trimmed, "dhcp_rate_pps", next.dhcp_rate_pps)?;
    next.igmp_rate_pps = parse_rate_field(trimmed, "igmp_rate_pps", next.igmp_rate_pps)?;

    if let Some(raw_ports) = extract_json_value_raw(trimmed, "trusted_ports") {
        let is_arr = raw_ports.starts_with('[') && raw_ports.ends_with(']');
        let is_str = raw_ports.starts_with('"') && raw_ports.ends_with('"');
        if !is_arr && !is_str && raw_ports != "null" {
            return Err("trusted_ports must be an array of interface names".to_string());
        }
        if is_arr {
            // Reject non-string entries inside array rather than silently ignoring them.
            let inner = &raw_ports[1..raw_ports.len() - 1];
            let mut parsed = Vec::new();
            let bytes = inner.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
                    i += 1;
                }
                if i >= bytes.len() {
                    break;
                }
                if bytes[i] != b'"' {
                    return Err("trusted_ports elements must be strings".to_string());
                }
                i += 1;
                let mut elem = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        elem.push(bytes[i] as char);
                        i += 1;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    let ch = inner[i..].chars().next().unwrap();
                    elem.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return Err("unterminated string in trusted_ports".to_string());
                }
                parsed.push(elem);
            }
            next.trusted_ports = validate_trusted_ports(&parsed)?;
        } else if raw_ports == "null" {
            next.trusted_ports.clear();
        } else {
            let parsed = extract_json_string_array(trimmed, "trusted_ports").unwrap_or_default();
            next.trusted_ports = validate_trusted_ports(&parsed)?;
        }
    }

    if let Some(alg_raw) = extract_json_value_raw(trimmed, "alg") {
        if !(alg_raw.starts_with('{') && alg_raw.ends_with('}')) {
            return Err("alg must be a JSON object".to_string());
        }
        if let Some(alg_obj) = find_json_object_raw(trimmed, "alg") {
            next.alg.ftp = parse_bool_field(alg_obj, "ftp", next.alg.ftp)?;
            next.alg.sip = parse_bool_field(alg_obj, "sip", next.alg.sip)?;
            next.alg.h323 = parse_bool_field(alg_obj, "h323", next.alg.h323)?;
            next.alg.pptp = parse_bool_field(alg_obj, "pptp", next.alg.pptp)?;
            next.alg.rtsp = parse_bool_field(alg_obj, "rtsp", next.alg.rtsp)?;
            next.alg.ipsec = parse_bool_field(alg_obj, "ipsec", next.alg.ipsec)?;
            next.alg.l2tp = parse_bool_field(alg_obj, "l2tp", next.alg.l2tp)?;
        }
    }

    Ok(next)
}

fn write_alg_support_json(
    w: &mut JsonWriter,
    key: &str,
    enabled: bool,
    info: &AlgSupportInfo,
) {
    w.key_obj(key);
    w.kv_bool("supported", info.supported);
    w.kv_str("state", info.state.as_str());
    w.kv_str("mode", info.mode);
    w.kv_str("module", info.module);
    w.kv_bool("nat_loaded", info.nat_loaded);
    w.kv_bool("active", enabled && info.is_ready_now());
    w.end_obj();
}

#[allow(clippy::too_many_arguments)]
fn write_state_response(
    board: &BoardCapabilities,
    cfg: &LanGuardConfig,
    caps: &KernelGuardCapabilities,
    lan_dev: &str,
    available_ports: &[String],
    static_arp_entries: &[StaticArpEntry],
    static_arp_permanent_count: usize,
    warnings: &[String],
    inet_present: bool,
    bridge_present: bool,
    write_meta: Option<(bool, usize, &str)>,
    receipt: &crate::receipt::Receipt5D,
) -> HttpResponse {
    let family = active_guard_family(cfg, caps);
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    if let Some((nft_checked, static_arp_applied, msg)) = write_meta {
        w.kv_bool("ok", true);
        w.kv_str("message", msg);
        w.kv_bool("nft_checked", nft_checked);
        w.kv_u64("static_arp_applied", static_arp_applied as u64);
    }
    w.kv_bool("dhcp_snooping_enabled", cfg.dhcp_snooping_enabled);
    w.key_arr("trusted_ports");
    for p in &cfg.trusted_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.kv_bool("arp_guard_enabled", cfg.arp_guard_enabled);
    w.kv_u64("arp_rate_pps", u64::from(cfg.arp_rate_pps));
    w.kv_u64("dhcp_rate_pps", u64::from(cfg.dhcp_rate_pps));
    w.kv_u64("igmp_rate_pps", u64::from(cfg.igmp_rate_pps));
    w.kv_bool("static_arp_from_dhcp", cfg.static_arp_from_dhcp);

    w.key_obj("alg");
    w.kv_bool("ftp", cfg.alg.ftp);
    w.kv_bool("sip", cfg.alg.sip);
    w.kv_bool("h323", cfg.alg.h323);
    w.kv_bool("pptp", cfg.alg.pptp);
    w.kv_bool("rtsp", cfg.alg.rtsp);
    w.kv_bool("ipsec", cfg.alg.ipsec);
    w.kv_bool("l2tp", cfg.alg.l2tp);
    w.end_obj();

    w.key_obj("alg_capabilities");
    write_alg_support_json(&mut w, "ftp", cfg.alg.ftp, &caps.alg.ftp);
    write_alg_support_json(&mut w, "sip", cfg.alg.sip, &caps.alg.sip);
    write_alg_support_json(&mut w, "h323", cfg.alg.h323, &caps.alg.h323);
    write_alg_support_json(&mut w, "pptp", cfg.alg.pptp, &caps.alg.pptp);
    write_alg_support_json(&mut w, "rtsp", cfg.alg.rtsp, &caps.alg.rtsp);
    write_alg_support_json(&mut w, "ipsec", cfg.alg.ipsec, &caps.alg.ipsec);
    write_alg_support_json(&mut w, "l2tp", cfg.alg.l2tp, &caps.alg.l2tp);
    w.end_obj();

    w.key_obj("capabilities");
    w.kv_bool("bridge_nft_supported", caps.bridge_nft_supported);
    w.kv_bool("bridge_meta_supported", caps.bridge_meta_supported);
    w.kv_bool("arp_nft_supported", caps.arp_nft_supported);
    w.kv_bool("inet_nft_supported", caps.inet_nft_supported);
    w.kv_str("active_guard_family", family.as_str());
    w.kv_u64("max_rate_pps", u64::from(MAX_RATE_PPS));
    w.end_obj();

    w.kv_str("lan_device", lan_dev);
    w.key_arr("available_ports");
    for p in available_ports {
        w.val_str(p);
    }
    w.end_arr();

    w.kv_u64("static_arp_count", static_arp_entries.len() as u64);
    w.kv_u64("static_arp_permanent_count", static_arp_permanent_count as u64);
    w.key_arr("static_arp_entries");
    for e in static_arp_entries {
        w.begin_obj();
        w.kv_str("name", &e.name);
        w.kv_str("ip", &e.ip);
        w.kv_str("mac", &e.mac);
        w.end_obj();
    }
    w.end_arr();

    w.kv_str("uci_path", UCI_CONFIG_PATH);
    w.kv_str("snippet_path", INET_SNIPPET_PATH);
    w.kv_str("bridge_snippet_path", BRIDGE_SNIPPET_PATH);
    w.kv_bool("snippet_present", inet_present);
    w.kv_bool("bridge_snippet_present", bridge_present);

    w.key_arr("warnings");
    for warn in warnings {
        w.val_str(warn);
    }
    w.end_arr();

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// Boot-time restoration (`server.rs` startup hook)
// ============================================================================

/// One-shot boot restoration called once on `ferro-apid` startup on live
/// hardware. Ensures:
/// 1. `fw4` `defaults.auto_helper` is `'0'` (and `nf_conntrack_helper = 0`) so
///    auto-probed ALG modules never silently enable SIP/H.323/FTP/PPTP behind
///    the user's back.
/// 2. `/etc/nftables.d/95-ferro-lan-guard.nft` and
///    `/usr/share/nftables.d/ruleset-post/95-ferro-lan-guard-bridge.nft` match
///    `/etc/config/ferro_sec_guard` (validated via `nft -c -f` before apply).
/// 3. Permanent static ARP neighbor bindings are re-applied to the volatile
///    kernel neighbor table whenever `static_arp_from_dhcp` is enabled.
pub fn restore_on_boot(sysroot: Option<&Path>) {
    if cfg!(test) {
        return;
    }
    let live = is_live_openwrt_sysroot(sysroot);
    if !live {
        return;
    }
    let _ = restore_on_boot_inner(sysroot, true);
}

pub(crate) fn restore_on_boot_inner(sysroot: Option<&Path>, live: bool) -> Result<bool, String> {
    let _guard = SEC_GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (cfg, _uci_exists) = load_config(sysroot);
    let mut caps = probe_kernel_capabilities(sysroot);
    if live {
        modprobe_bridge_meta_live(sysroot);
        modprobe_alg_live(&cfg, &caps);
        // modprobe may have moved modules from `loadable` to `loaded`; the
        // probe cache must not hand back the pre-modprobe snapshot.
        invalidate_kernel_caps_cache();
        caps = probe_kernel_capabilities(sysroot);
    }

    let lan_dev = resolve_lan_device(sysroot);
    let mut inet_snippet = render_inet_nft_snippet(&cfg, &caps, &lan_dev);
    let mut bridge_snippet = render_bridge_nft_snippet(&cfg, &caps, &lan_dev);

    if live {
        if check_inet_snippet_live(&inet_snippet).is_err() {
            return Ok(false);
        }
        if let Some(ref br_content) = bridge_snippet {
            if run_nft_check_content(br_content, "boot-bridge").is_err() {
                if caps.can_use_scoped_bridge() {
                    caps.bridge_nft_supported = false;
                    caps.bridge_meta_supported = false;
                    inet_snippet = render_inet_nft_snippet(&cfg, &caps, &lan_dev);
                    bridge_snippet = render_bridge_nft_snippet(&cfg, &caps, &lan_dev);
                    if check_inet_snippet_live(&inet_snippet).is_err() {
                        return Ok(false);
                    }
                    if let Some(ref arp_content) = bridge_snippet {
                        if run_nft_check_content(arp_content, "boot-arp").is_err() {
                            bridge_snippet = None;
                        }
                    }
                } else {
                    bridge_snippet = None;
                }
            }
        }
    }

    let (fw_changed, prev_fw) = ensure_firewall_auto_helper_disabled(sysroot, live)?;

    let inet_path = resolve_in_sysroot(sysroot, INET_SNIPPET_PATH);
    let bridge_path = resolve_in_sysroot(sysroot, BRIDGE_SNIPPET_PATH);
    let prev_inet = fs::read(&inet_path).ok();
    let prev_bridge = fs::read(&bridge_path).ok();

    let mut nft_changed = fw_changed;
    if prev_inet.as_deref() != Some(inet_snippet.as_bytes()) {
        write_atomic_0644(&inet_path, &inet_snippet)?;
        nft_changed = true;
    }
    match &bridge_snippet {
        Some(content) => {
            if prev_bridge.as_deref() != Some(content.as_bytes()) {
                write_atomic_0644(&bridge_path, content)?;
                nft_changed = true;
            }
        }
        None => {
            if bridge_path.exists() {
                let _ = fs::remove_file(&bridge_path);
                nft_changed = true;
            }
        }
    }

    if live && nft_changed {
        if bridge_snippet.is_none() {
            cleanup_stale_bridge_tables_live();
        }
        if let Err(err) = reload_firewall_live() {
            if fw_changed {
                restore_file_snapshot(&resolve_in_sysroot(sysroot, FIREWALL_UCI_PATH), prev_fw);
            }
            restore_file_snapshot(&inet_path, prev_inet);
            restore_file_snapshot(&bridge_path, prev_bridge);
            let _ = reload_firewall_live();
            return Err(err);
        }
    }

    if live && cfg.static_arp_from_dhcp {
        let entries = collect_dhcp_static_arp_entries(sysroot);
        let _ = apply_static_arp_live(true, &entries, &lan_dev);
    }

    Ok(nft_changed)
}

// ============================================================================
// HTTP Handlers (`GET / POST /api/security/lan-guard`)
// ============================================================================

pub fn handle_security_lan_guard_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let (cfg, uci_exists) = load_config(sysroot);
    let caps = probe_kernel_capabilities(sysroot);
    let lan_dev = resolve_lan_device(sysroot);
    let available_ports = discover_lan_bridge_ports(sysroot, &lan_dev);
    let static_arp_entries = collect_dhcp_static_arp_entries(sysroot);
    let static_arp_perm = count_permanent_arp_neighbors(sysroot, &lan_dev, &static_arp_entries);
    let warnings = collect_warnings(&cfg, &caps);
    let inet_present = resolve_in_sysroot(sysroot, INET_SNIPPET_PATH).is_file();
    let bridge_present = resolve_in_sysroot(sysroot, BRIDGE_SNIPPET_PATH).is_file();

    let receipt = build_read_receipt(
        board,
        uci_exists || inet_present || caps.inet_nft_supported,
        HwProgrammed::NotApplicable,
        "LAN security guard (DHCP snooping, flood rate limits, static ARP) & NAT ALG kernel capability inventory",
    );

    write_state_response(
        board,
        &cfg,
        &caps,
        &lan_dev,
        &available_ports,
        &static_arp_entries,
        static_arp_perm,
        &warnings,
        inet_present,
        bridge_present,
        None,
        &receipt,
    )
}

pub fn handle_security_lan_guard_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let Ok(body) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "INVALID_UTF8", "request body must be UTF-8", req_id);
    };

    let _guard = SEC_GUARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // modprobe / nftables changes may alter kernel capabilities; force a fresh
    // probe for this write and refresh the live cache afterwards.
    invalidate_kernel_caps_cache();
    let (current, _) = load_config(sysroot);
    let next = match parse_post_payload(body, &current) {
        Ok(cfg) => cfg,
        Err(msg) => {
            return HttpResponse::error_json(400, "INVALID_LAN_GUARD_CONFIG", &msg, req_id);
        }
    };

    let live = is_live_openwrt_sysroot(sysroot);
    let mut caps = probe_kernel_capabilities(sysroot);
    if live {
        modprobe_bridge_meta_live(sysroot);
        modprobe_alg_live(&next, &caps);
        // modprobe may have moved modules from `loadable` to `loaded`; the
        // probe cache must not hand back the pre-modprobe snapshot.
        invalidate_kernel_caps_cache();
        caps = probe_kernel_capabilities(sysroot);
    }

    let lan_dev = resolve_lan_device(sysroot);
    let available_ports = discover_lan_bridge_ports(sysroot, &lan_dev);
    let allowed_trusted: BTreeSet<&str> = available_ports
        .iter()
        .map(String::as_str)
        .chain(board.lan_ifnames.iter().copied())
        .collect();
    if let Some(bad) = next
        .trusted_ports
        .iter()
        .find(|p| !allowed_trusted.contains(p.as_str()))
    {
        return HttpResponse::error_json(
            400,
            "INVALID_LAN_GUARD_CONFIG",
            &format!(
                "trusted_ports 包含当前机型不存在的网口 '{}'（支持: {}）",
                bad,
                if allowed_trusted.is_empty() {
                    "自动".to_string()
                } else {
                    allowed_trusted.iter().copied().collect::<Vec<_>>().join("/")
                }
            ),
            req_id,
        );
    }
    let static_arp_entries = collect_dhcp_static_arp_entries(sysroot);

    let mut inet_snippet = render_inet_nft_snippet(&next, &caps, &lan_dev);
    let mut bridge_snippet = render_bridge_nft_snippet(&next, &caps, &lan_dev);
    let mut nft_checked = false;

    if live {
        if let Err(err) = check_inet_snippet_live(&inet_snippet) {
            return HttpResponse::error_json_reason(
                422,
                "NFT_VALIDATION_FAILED",
                "nftables inet snippet pre-check failed; configuration was not applied",
                req_id,
                &err,
            );
        }
        if let Some(ref br_content) = bridge_snippet {
            if let Err(br_err) = run_nft_check_content(br_content, "bridge") {
                if caps.can_use_scoped_bridge() {
                    // Graceful automatic fallback to inet/arp if kernel lacks bridge/meta support.
                    caps.bridge_nft_supported = false;
                    caps.bridge_meta_supported = false;
                    inet_snippet = render_inet_nft_snippet(&next, &caps, &lan_dev);
                    bridge_snippet = render_bridge_nft_snippet(&next, &caps, &lan_dev);
                    if let Err(fb_err) = check_inet_snippet_live(&inet_snippet) {
                        return HttpResponse::error_json_reason(
                            422,
                            "NFT_VALIDATION_FAILED",
                            "nftables fallback snippet pre-check failed; configuration was not applied",
                            req_id,
                            &fb_err,
                        );
                    }
                    if let Some(ref arp_content) = bridge_snippet {
                        if run_nft_check_content(arp_content, "arp").is_err() {
                            caps.arp_nft_supported = false;
                            bridge_snippet = None;
                        }
                    }
                } else {
                    return HttpResponse::error_json_reason(
                        422,
                        "NFT_VALIDATION_FAILED",
                        "nftables bridge/arp snippet pre-check failed; configuration was not applied",
                        req_id,
                        &br_err,
                    );
                }
            }
        }
        nft_checked = true;
    }

    let uci_path = resolve_in_sysroot(sysroot, UCI_CONFIG_PATH);
    let fw_path = resolve_in_sysroot(sysroot, FIREWALL_UCI_PATH);
    let inet_path = resolve_in_sysroot(sysroot, INET_SNIPPET_PATH);
    let bridge_path = resolve_in_sysroot(sysroot, BRIDGE_SNIPPET_PATH);

    let prev_uci = fs::read(&uci_path).ok();
    let prev_inet = fs::read(&inet_path).ok();
    let prev_bridge = fs::read(&bridge_path).ok();

    let (fw_changed, prev_fw) = match ensure_firewall_auto_helper_disabled(sysroot, live) {
        Ok(res) => res,
        Err(e) => {
            return HttpResponse::error_json_reason(
                500,
                "UCI_WRITE_FAILED",
                "failed updating /etc/config/firewall auto_helper='0'",
                req_id,
                &e,
            );
        }
    };

    let uci_text = render_uci(&next);
    if let Err(e) = write_atomic_0644(&uci_path, &uci_text) {
        if fw_changed {
            restore_file_snapshot(&fw_path, prev_fw);
        }
        return HttpResponse::error_json_reason(
            500,
            "UCI_WRITE_FAILED",
            "failed writing /etc/config/ferro_sec_guard",
            req_id,
            &e,
        );
    }

    if let Err(e) = write_atomic_0644(&inet_path, &inet_snippet) {
        if fw_changed {
            restore_file_snapshot(&fw_path, prev_fw);
        }
        restore_file_snapshot(&uci_path, prev_uci);
        return HttpResponse::error_json_reason(
            500,
            "NFT_WRITE_FAILED",
            "failed writing /etc/nftables.d/95-ferro-lan-guard.nft",
            req_id,
            &e,
        );
    }

    let bridge_write_res = match &bridge_snippet {
        Some(content) => write_atomic_0644(&bridge_path, content),
        None => {
            if bridge_path.exists() {
                fs::remove_file(&bridge_path)
                    .map_err(|e| format!("failed removing stale bridge snippet: {e}"))
            } else {
                Ok(())
            }
        }
    };
    if let Err(e) = bridge_write_res {
        if fw_changed {
            restore_file_snapshot(&fw_path, prev_fw);
        }
        restore_file_snapshot(&uci_path, prev_uci);
        restore_file_snapshot(&inet_path, prev_inet);
        return HttpResponse::error_json_reason(
            500,
            "NFT_WRITE_FAILED",
            "failed updating bridge nftables snippet",
            req_id,
            &e,
        );
    }

    let mut warnings = collect_warnings(&next, &caps);
    let mut static_arp_applied = 0usize;

    if live {
        if bridge_snippet.is_none() || !caps.can_use_scoped_bridge() {
            cleanup_stale_bridge_tables_live();
        }
        if let Err(reload_err) = reload_firewall_live() {
            // Roll back all mutated files atomically and reload prior valid ruleset.
            if fw_changed {
                restore_file_snapshot(&fw_path, prev_fw);
            }
            restore_file_snapshot(&uci_path, prev_uci);
            restore_file_snapshot(&inet_path, prev_inet);
            restore_file_snapshot(&bridge_path, prev_bridge);
            let _ = reload_firewall_live();
            return HttpResponse::error_json_reason(
                500,
                "NFT_APPLY_FAILED",
                "firewall reload failed; rolled back to previous LAN guard configuration",
                req_id,
                &reload_err,
            );
        }
        if next.static_arp_from_dhcp || current.static_arp_from_dhcp {
            let (applied, arp_errs) =
                apply_static_arp_live(next.static_arp_from_dhcp, &static_arp_entries, &lan_dev);
            static_arp_applied = applied;
            warnings.extend(arp_errs);
        }
    }

    let static_arp_perm = count_permanent_arp_neighbors(sysroot, &lan_dev, &static_arp_entries);
    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        if live {
            "LAN guard UCI saved, fw4 auto_helper=0 enforced, nft -c -f pre-checked, and fw4 reloaded"
        } else {
            "LAN guard UCI & nftables snippets staged cleanly"
        },
    );

    let msg = if warnings.is_empty() {
        "局域网安全防护与 NAT ALG 配置已保存并生效"
    } else {
        "配置已保存（部分能力受内核支持限制，详见提示）"
    };

    write_state_response(
        board,
        &next,
        &caps,
        &lan_dev,
        &available_ports,
        &static_arp_entries,
        static_arp_perm,
        &warnings,
        inet_path.is_file(),
        bridge_path.is_file(),
        Some((nft_checked, static_arp_applied, msg)),
        &receipt,
    )
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{extract_json_bool, extract_json_string, extract_json_u64};
    use crate::infra::uci::parse_uci_str;
    use std::collections::BTreeMap;

    fn make_tmp_sysroot(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!(
            "/tmp/ferro_sec_guard_{}_{}_{}",
            std::process::id(),
            tag,
            &random_hex_token()[..6]
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("etc/config")).unwrap();
        fs::create_dir_all(p.join("etc/nftables.d")).unwrap();
        fs::create_dir_all(p.join("usr/share/nftables.d/ruleset-post")).unwrap();
        p
    }

    fn make_post_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/security/lan-guard".to_string(),
            path: "/api/security/lan-guard".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn sample_caps(bridge: bool, rtsp: bool) -> KernelGuardCapabilities {
        let mk_ct = |module: &'static str, ok: bool| AlgSupportInfo {
            supported: ok,
            state: if ok {
                AlgKernelState::Loaded
            } else {
                AlgKernelState::Unsupported
            },
            mode: "ct_helper",
            module,
            nat_loaded: ok,
        };
        let mk_pt = || AlgSupportInfo {
            supported: true,
            state: AlgKernelState::Passthrough,
            mode: "passthrough",
            module: "nf_tables",
            nat_loaded: true,
        };
        KernelGuardCapabilities {
            bridge_nft_supported: bridge,
            bridge_meta_supported: bridge,
            arp_nft_supported: true,
            inet_nft_supported: true,
            alg: AlgCapabilities {
                ftp: mk_ct("nf_conntrack_ftp", true),
                sip: mk_ct("nf_conntrack_sip", true),
                h323: mk_ct("nf_conntrack_h323", true),
                pptp: mk_ct("nf_conntrack_pptp", true),
                rtsp: mk_ct("nf_conntrack_rtsp", rtsp),
                ipsec: mk_pt(),
                l2tp: mk_pt(),
            },
        }
    }

    #[test]
    fn uci_roundtrip_preserves_all_fields_and_ports() {
        let cfg = LanGuardConfig {
            dhcp_snooping_enabled: true,
            trusted_ports: vec!["lan1".to_string(), "lan5.10".to_string()],
            arp_guard_enabled: true,
            arp_rate_pps: 250,
            dhcp_rate_pps: 60,
            igmp_rate_pps: 40,
            static_arp_from_dhcp: true,
            alg: AlgConfig {
                ftp: true,
                sip: true,
                h323: true,
                pptp: false,
                rtsp: true,
                ipsec: false,
                l2tp: true,
            },
        };
        let rendered = render_uci(&cfg);
        assert!(rendered.contains("config guard 'main'"));
        assert!(rendered.contains("list trusted_port 'lan1'"));
        assert!(rendered.contains("list trusted_port 'lan5.10'"));
        assert!(rendered.contains("config alg 'alg'"));

        let parsed = parse_config_from_sections(&parse_uci_str(&rendered));
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn port_and_rate_validation_rejects_injection_and_out_of_range() {
        for good in ["lan1", "eth0", "br-lan", "lan5.100", "phy0-ap0", "a"] {
            assert!(is_valid_port_name(good), "expected valid port: {good}");
        }
        for bad in [
            "",
            "-lan1",
            "lan1;drop",
            "lan1\" }",
            "lan 1",
            "lan1\n",
            "lan..1",
            "lan*",
            "interface_name_too_long_16",
        ] {
            assert!(!is_valid_port_name(bad), "expected invalid port: {bad:?}");
        }

        assert_eq!(validate_rate_pps(0, "arp_rate_pps").unwrap(), 0);
        assert_eq!(validate_rate_pps(10_000, "arp_rate_pps").unwrap(), 10_000);
        assert!(validate_rate_pps(-1, "arp_rate_pps").is_err());
        assert!(validate_rate_pps(10_001, "arp_rate_pps").is_err());

        let base = LanGuardConfig::default();
        assert!(parse_post_payload(r#"{"trusted_ports":["lan1;reboot"]}"#, &base).is_err());
        assert!(parse_post_payload(r#"{"trusted_ports":[123]}"#, &base).is_err());
        assert!(parse_post_payload(r#"{"trusted_ports":42}"#, &base).is_err());
        assert!(parse_post_payload(r#"{"arp_rate_pps":10001}"#, &base).is_err());
        assert!(parse_post_payload(r#"{"dhcp_rate_pps":-5}"#, &base).is_err());
        assert!(parse_post_payload(r#"{"igmp_rate_pps":"fast"}"#, &base).is_err());
        assert!(parse_post_payload(r#"{"alg":"ftp"}"#, &base).is_err());
        assert!(parse_post_payload("not-json", &base).is_err());
    }

    #[test]
    fn bridge_snippet_blocks_rogue_dhcp_never_local_output_and_honors_trusted_ports() {
        let caps = sample_caps(true, false);

        // 1. Default empty trusted_ports: block ALL LAN port DHCP server responses
        let cfg_all = LanGuardConfig {
            dhcp_snooping_enabled: true,
            trusted_ports: vec![],
            arp_guard_enabled: true,
            arp_rate_pps: 120,
            ..Default::default()
        };
        let br = render_bridge_nft_snippet(&cfg_all, &caps, "br-lan.1")
            .expect("bridge snippet expected");
        assert!(br.contains("table bridge ferro_lan_guard\nflush table bridge ferro_lan_guard\n"));
        assert!(br.contains("table bridge ferro_lan_guard {"));
        assert!(br.contains("hook input priority -200"));
        assert!(br.contains("hook forward priority -200"));
        assert!(
            !br.contains("hook output"),
            "must NEVER hook bridge output so router dnsmasq is never blocked"
        );
        // Must scope strictly to underlying bridge master `br-lan` (stripped from `br-lan.1`)
        assert_eq!(
            br.matches("meta ibrname != \"br-lan\" return").count(),
            2,
            "both input and forward chains must isolate LAN bridge via meta ibrname"
        );
        assert!(br.contains("ether type ip udp sport 67 drop"));
        assert!(br.contains("vlan type ip udp sport 67 drop"));
        assert!(!br.contains("iifname !="));
        assert!(br.contains("ether type arp limit rate over 120/second drop"));
        assert!(br.contains("vlan type arp limit rate over 120/second drop"));

        // 2. Trusted ports configured: exclude trusted ports cleanly on untagged + 802.1Q VLAN
        let cfg_trusted = LanGuardConfig {
            dhcp_snooping_enabled: true,
            trusted_ports: vec!["lan1".to_string(), "lan2".to_string()],
            arp_guard_enabled: false,
            arp_rate_pps: 120,
            ..Default::default()
        };
        let br2 = render_bridge_nft_snippet(&cfg_trusted, &caps, "br-lan")
            .expect("bridge snippet expected");
        assert!(br2.contains("iifname != { \"lan1\", \"lan2\" } ether type ip udp sport 67 drop"));
        assert!(br2.contains("iifname != { \"lan1\", \"lan2\" } vlan type ip udp sport 67 drop"));
        assert!(
            !br2.contains("ether type arp limit rate"),
            "ARP rule must not be emitted when arp_guard_enabled=false"
        );

        // 3. Both snooping & ARP disabled -> None
        let cfg_off = LanGuardConfig::default();
        assert!(render_bridge_nft_snippet(&cfg_off, &caps, "br-lan").is_none());
    }

    #[test]
    fn inet_fallback_and_flood_and_alg_snippet_rules_are_fw4_safe() {
        let caps_no_br = sample_caps(false, false);
        let cfg = LanGuardConfig {
            dhcp_snooping_enabled: true,
            trusted_ports: vec!["lan1".to_string()],
            arp_guard_enabled: true,
            arp_rate_pps: 150,
            dhcp_rate_pps: 50,
            igmp_rate_pps: 30,
            static_arp_from_dhcp: false,
            alg: AlgConfig {
                ftp: true,
                sip: true,
                h323: true,
                pptp: true,
                rtsp: true, // unsupported in caps_no_br -> skipped honestly!
                ipsec: false,
                l2tp: true,
            },
        };

        let inet = render_inet_nft_snippet(&cfg, &caps_no_br, "br-lan");
        // Must NEVER contain top-level `table ...` since fw4 includes /etc/nftables.d/*.nft inside `table inet fw4`!
        assert!(
            !inet.contains("\ntable "),
            "inet snippet included inside fw4 table must not declare nested table"
        );
        // Inet fallback for DHCP snooping (input & forward only, never output)
        assert!(inet.contains("iifname \"br-lan\" udp sport 67 drop"));
        // DHCP & IGMP rate limits
        assert!(inet.contains("udp dport { 67, 68 } limit rate over 50/second drop"));
        assert!(inet.contains("ip protocol igmp limit rate over 30/second drop"));
        // Supported ALGs emit CT helper definitions + prerouting/output rules
        assert!(inet.contains("ct helper ferro_alg_ftp"));
        assert!(inet.contains("ct helper ferro_alg_sip_udp"));
        assert!(inet.contains("ct helper ferro_alg_h323_ras"));
        assert!(inet.contains("type \"RAS\" protocol udp;"));
        assert!(inet.contains("ct helper ferro_alg_h323_q931"));
        assert!(inet.contains("type \"Q.931\" protocol tcp;"));
        assert!(
            !inet.contains("type \"h323\""),
            "Linux 7.3 nf_conntrack_h323 registers RAS and Q.931, never 'h323'"
        );
        assert!(inet.contains("ct helper ferro_alg_pptp"));
        assert!(inet.contains("ct helper set \"ferro_alg_ftp\""));
        assert!(inet.contains("ct helper set \"ferro_alg_pptp\""));
        assert!(inet.contains("hook prerouting priority -150"));
        assert!(inet.contains("hook output priority -150"));
        // Unsupported RTSP must NOT emit broken ct helper definition
        assert!(!inet.contains("ct helper ferro_alg_rtsp {"));
        assert!(inet.contains("ALG rtsp requested but kernel helper nf_conntrack_rtsp unavailable"));
        // IPsec disabled -> dropped in forward; L2TP enabled -> accepted in forward
        assert!(inet.contains("meta l4proto { esp, ah } drop comment \"ferro-alg-block-ipsec\""));
        assert!(inet.contains("udp dport { 500, 4500 } drop comment \"ferro-alg-block-ipsec-ike\""));
        assert!(inet.contains("udp dport 1701 accept comment \"ferro-alg-l2tp-passthrough\""));

        // ARP fallback table emitted in ruleset-post snippet with idempotent flush
        let arp_fb = render_bridge_nft_snippet(&cfg, &caps_no_br, "br-lan")
            .expect("ARP fallback expected");
        assert!(arp_fb.contains("table arp ferro_lan_guard_arp\nflush table arp ferro_lan_guard_arp\n"));
        assert!(arp_fb.contains("table arp ferro_lan_guard_arp {"));
        assert!(arp_fb.contains("limit rate over 150/second drop"));

        let warns = collect_warnings(&cfg, &caps_no_br);
        assert!(warns.iter().any(|w| w.contains("rtsp")));
        assert!(warns.iter().any(|w| w.contains("inet fallback")));
    }

    #[test]
    fn kernel_capability_probing_reads_sys_module_kallsyms_and_lib_modules() {
        let root = make_tmp_sysroot("caps");
        fs::create_dir_all(root.join("sys/module/nf_tables")).unwrap();
        fs::create_dir_all(root.join("sys/module/nf_conntrack_ftp")).unwrap();
        fs::create_dir_all(root.join("sys/module/nf_nat_ftp")).unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        fs::write(
            root.join("proc/kallsyms"),
            "ffffffc008001000 t ct_sip_parse_request\n\
             ffffffc008002000 t nft_do_chain_bridge [nf_tables]\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("lib/modules/7.3.10")).unwrap();
        fs::write(root.join("lib/modules/7.3.10/nf_conntrack_h323.ko"), b"ELF").unwrap();

        let caps = probe_kernel_capabilities(Some(&root));
        assert!(caps.inet_nft_supported);
        assert!(caps.bridge_nft_supported);
        assert_eq!(caps.alg.ftp.state, AlgKernelState::Loaded);
        assert!(caps.alg.ftp.nat_loaded);
        assert_eq!(caps.alg.sip.state, AlgKernelState::Builtin);
        assert_eq!(caps.alg.h323.state, AlgKernelState::Loadable);
        assert_eq!(caps.alg.pptp.state, AlgKernelState::Unsupported);
        assert_eq!(caps.alg.rtsp.state, AlgKernelState::Unsupported);
        assert_eq!(caps.alg.ipsec.state, AlgKernelState::Passthrough);
        assert_eq!(caps.alg.l2tp.state, AlgKernelState::Passthrough);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dhcp_static_arp_collection_filters_invalid_and_normalizes_macs() {
        let root = make_tmp_sysroot("dhcp");
        fs::write(
            root.join("etc/config/dhcp"),
            "config host\n\
             \toption name 'NAS'\n\
             \toption mac 'AA:BB:CC:DD:EE:01'\n\
             \toption ip '192.168.10.50'\n\n\
             config host\n\
             \toption name 'MulticastBad'\n\
             \toption mac '01:00:5e:00:00:01'\n\
             \toption ip '192.168.10.51'\n\n\
             config host\n\
             \toption name 'BroadcastBad'\n\
             \toption mac 'FF:FF:FF:FF:FF:FF'\n\
             \toption ip '192.168.10.52'\n\n\
             config host\n\
             \toption name 'LoopbackBad'\n\
             \toption mac '02:11:22:33:44:55'\n\
             \toption ip '127.0.0.1'\n\n\
             config host\n\
             \toption name 'Printer'\n\
             \tlist mac '00:11:22:33:44:55'\n\
             \toption ip '192.168.10.60'\n",
        )
        .unwrap();

        let entries = collect_dhcp_static_arp_entries(Some(&root));
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "NAS");
        assert_eq!(entries[0].ip, "192.168.10.50");
        assert_eq!(entries[0].mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(entries[1].name, "Printer");
        assert_eq!(entries[1].ip, "192.168.10.60");
        assert_eq!(entries[1].mac, "00:11:22:33:44:55");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn http_handlers_roundtrip_persist_partial_update_and_cleanup_bridge_snippet() {
        let root = make_tmp_sysroot("http");
        let board = BoardCapabilities::g100s_17n3();
        fs::create_dir_all(root.join("sys/module/nf_tables")).unwrap();
        fs::create_dir_all(root.join("sys/module/nf_conntrack_ftp")).unwrap();
        fs::create_dir_all(root.join("sys/module/nft_meta_bridge")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/br-lan/brif/lan1")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/br-lan/brif/lan2")).unwrap();
        fs::write(
            root.join("etc/config/firewall"),
            "# keep user comment\n\
             config defaults\n\
             \toption input 'REJECT'\n\
             \toption output 'ACCEPT'\n\
             \toption forward 'REJECT'\n\
             \toption flow_offloading '1'\n\n\
             config zone\n\
             \toption name 'lan'\n\
             \toption auto_helper '1'\n",
        )
        .unwrap();

        // 1. Initial GET returns defaults + discovered bridge ports
        let r0 = handle_security_lan_guard_get(Some(&root), &board);
        assert_eq!(r0.status, 200);
        let b0 = String::from_utf8(r0.body).unwrap();
        assert_eq!(extract_json_bool(&b0, "dhcp_snooping_enabled"), Some(false));
        assert!(b0.contains("\"lan1\"") && b0.contains("\"lan2\""));

        // 2. POST enables snooping + ARP/DHCP/IGMP limits + trusted port
        let p1 = make_post_req(
            r#"{"dhcp_snooping_enabled":true,"trusted_ports":["lan1"],"arp_guard_enabled":true,"arp_rate_pps":200,"dhcp_rate_pps":40,"igmp_rate_pps":25,"static_arp_from_dhcp":true,"alg":{"ftp":true,"sip":false,"pptp":false,"ipsec":true,"l2tp":false}}"#,
        );
        let r1 = handle_security_lan_guard_post(&p1, Some(&root), &board, "req-1");
        assert_eq!(r1.status, 200);
        let b1 = String::from_utf8(r1.body).unwrap();
        assert_eq!(extract_json_bool(&b1, "ok"), Some(true));
        assert_eq!(extract_json_bool(&b1, "dhcp_snooping_enabled"), Some(true));
        assert_eq!(extract_json_u64(&b1, "arp_rate_pps"), Some(200));
        assert_eq!(extract_json_bool(&b1, "snippet_present"), Some(true));
        assert_eq!(extract_json_bool(&b1, "bridge_snippet_present"), Some(true));

        let inet_disk = fs::read_to_string(root.join("etc/nftables.d/95-ferro-lan-guard.nft")).unwrap();
        assert!(inet_disk.contains("ct helper set \"ferro_alg_ftp\""));
        assert!(inet_disk.contains("limit rate over 40/second drop"));
        assert!(inet_disk.contains("limit rate over 25/second drop"));
        assert!(inet_disk.contains("ferro-alg-block-l2tp"));

        let br_disk = fs::read_to_string(
            root.join("usr/share/nftables.d/ruleset-post/95-ferro-lan-guard-bridge.nft"),
        )
        .unwrap();
        assert!(br_disk.contains("table bridge ferro_lan_guard\nflush table bridge ferro_lan_guard\n"));
        assert!(br_disk.contains("meta ibrname != \"br-lan\" return"));
        assert!(br_disk.contains("iifname != { \"lan1\" } ether type ip udp sport 67 drop"));
        assert!(br_disk.contains("iifname != { \"lan1\" } vlan type ip udp sport 67 drop"));
        assert!(br_disk.contains("ether type arp limit rate over 200/second drop"));

        // Verify `/etc/config/firewall` losslessly disabled `auto_helper` in defaults & zone
        let fw_after = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
        assert!(fw_after.contains("# keep user comment"));
        assert!(fw_after.contains("option flow_offloading '1'"));
        assert!(fw_after.contains("option auto_helper '0'"));
        assert!(!fw_after.contains("option auto_helper '1'"));

        // 3. Partial POST touching only `alg` preserves snooping/ports/rates
        let p2 = make_post_req(r#"{"alg":{"l2tp":true}}"#);
        let r2 = handle_security_lan_guard_post(&p2, Some(&root), &board, "req-2");
        assert_eq!(r2.status, 200);
        let b2 = String::from_utf8(r2.body).unwrap();
        assert_eq!(extract_json_bool(&b2, "dhcp_snooping_enabled"), Some(true));
        assert_eq!(extract_json_u64(&b2, "arp_rate_pps"), Some(200));
        assert!(b2.contains("\"lan1\""));

        // 4. POST clearing trusted_ports & disabling bridge features removes stale bridge file
        let p3 = make_post_req(
            r#"{"dhcp_snooping_enabled":false,"arp_guard_enabled":false,"trusted_ports":[]}"#,
        );
        let r3 = handle_security_lan_guard_post(&p3, Some(&root), &board, "req-3");
        assert_eq!(r3.status, 200);
        let b3 = String::from_utf8(r3.body).unwrap();
        assert_eq!(extract_json_bool(&b3, "bridge_snippet_present"), Some(false));
        assert!(!root
            .join("usr/share/nftables.d/ruleset-post/95-ferro-lan-guard-bridge.nft")
            .exists());

        // 5. Invalid POST returns 400 with structured error
        let p_bad = make_post_req(r#"{"arp_rate_pps":99999}"#);
        let r_bad = handle_security_lan_guard_post(&p_bad, Some(&root), &board, "req-bad");
        assert_eq!(r_bad.status, 400);
        let b_bad = String::from_utf8(r_bad.body).unwrap();
        assert_eq!(
            extract_json_string(&b_bad, "code").as_deref(),
            Some("INVALID_LAN_GUARD_CONFIG")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn custom_lan_device_network_port_fallback_and_rtsp_supported_snippet() {
        let root = make_tmp_sysroot("netdev");
        fs::write(
            root.join("etc/config/network"),
            "config device\n\
             \toption name 'br-corp'\n\
             \toption type 'bridge'\n\
             \tlist ports 'lan2'\n\
             \tlist ports 'lan4'\n\n\
             config interface 'lan'\n\
             \toption device 'br-corp'\n",
        )
        .unwrap();

        let lan_dev = resolve_lan_device(Some(&root));
        assert_eq!(lan_dev, "br-corp");
        let ports = discover_lan_bridge_ports(Some(&root), &lan_dev);
        assert_eq!(ports, vec!["lan2".to_string(), "lan4".to_string()]);

        // When RTSP IS supported & enabled, ct helper ferro_alg_rtsp is emitted on TCP 554
        let caps_all = sample_caps(true, true);
        let cfg_rtsp = LanGuardConfig {
            alg: AlgConfig {
                ftp: false,
                sip: false,
                h323: false,
                pptp: false,
                rtsp: true,
                ipsec: true,
                l2tp: true,
            },
            ..Default::default()
        };
        let snippet_rtsp = render_inet_nft_snippet(&cfg_rtsp, &caps_all, &lan_dev);
        assert!(snippet_rtsp.contains("ct helper ferro_alg_rtsp {"));
        assert!(snippet_rtsp.contains("tcp dport 554 ct helper set \"ferro_alg_rtsp\""));
        assert!(!snippet_rtsp.contains("ct helper ferro_alg_ftp"));

        // When all CT helpers are disabled, no ct helper blocks or alg_prerouting chain emitted
        let cfg_none = LanGuardConfig {
            alg: AlgConfig {
                ftp: false,
                sip: false,
                h323: false,
                pptp: false,
                rtsp: false,
                ipsec: true,
                l2tp: true,
            },
            ..Default::default()
        };
        let snippet_none = render_inet_nft_snippet(&cfg_none, &caps_all, &lan_dev);
        assert!(!snippet_none.contains("ct helper "));
        assert!(!snippet_none.contains("ferro_lan_guard_alg_prerouting"));
        assert!(snippet_none.contains("iifname \"br-corp\""));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn boot_restore_disables_fw4_auto_helper_regenerates_snippets_and_counts_permanent_arp() {
        let root = make_tmp_sysroot("boot");
        fs::create_dir_all(root.join("sys/module/nf_tables")).unwrap();
        fs::create_dir_all(root.join("sys/module/nft_meta_bridge")).unwrap();
        fs::create_dir_all(root.join("sys/module/nf_conntrack_ftp")).unwrap();
        fs::create_dir_all(root.join("proc/net")).unwrap();

        fs::write(
            root.join("etc/config/firewall"),
            "config defaults\n\
             \toption syn_flood '1'\n\
             \toption input 'ACCEPT'\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/dhcp"),
            "config host\n\
             \toption name 'NAS'\n\
             \toption mac 'AA:BB:CC:DD:EE:01'\n\
             \toption ip '192.168.10.50'\n\n\
             config host\n\
             \toption name 'TV'\n\
             \toption mac 'AA:BB:CC:DD:EE:02'\n\
             \toption ip '192.168.10.51'\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/ferro_sec_guard"),
            render_uci(&LanGuardConfig {
                dhcp_snooping_enabled: true,
                trusted_ports: vec!["lan1".to_string()],
                static_arp_from_dhcp: true,
                ..Default::default()
            }),
        )
        .unwrap();
        // Only 1 of 2 static leases has ATF_PERM (0x6) in `/proc/net/arp`; second is dynamic (0x2).
        fs::write(
            root.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.10.50    0x1         0x6         aa:bb:cc:dd:ee:01     *        br-lan\n\
             192.168.10.51    0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n",
        )
        .unwrap();

        let changed_first = restore_on_boot_inner(Some(&root), false).expect("boot restore");
        assert!(changed_first, "first boot restore should write auto_helper=0 and snippets");
        let changed_second = restore_on_boot_inner(Some(&root), false).expect("boot restore idempotent");
        assert!(!changed_second, "second boot restore must be idempotent");

        let fw_text = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
        assert!(fw_text.contains("option auto_helper '0'"));
        assert!(fw_text.contains("option syn_flood '1'"));
        assert!(root.join("etc/nftables.d/95-ferro-lan-guard.nft").is_file());
        assert!(root
            .join("usr/share/nftables.d/ruleset-post/95-ferro-lan-guard-bridge.nft")
            .is_file());

        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_security_lan_guard_get(Some(&root), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert_eq!(extract_json_u64(&body, "static_arp_count"), Some(2));
        assert_eq!(
            extract_json_u64(&body, "static_arp_permanent_count"),
            Some(1),
            "must honestly report only 1 permanent entry, not fake 2"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn kallsyms_index_matches_exact_prefix_and_module_tag() {
        let raw = "\n\
            0000000000000000 T nf_conntrack_ftp\n\
            0000000000000000 t nf_nat_ftp_hook\n\
            0000000000000000 t some_helper\t[nft_meta_bridge]\n\
            0000000000000000 D nft_meta_bridge\n";
        let idx = KallsymsIndex::parse(raw);
        assert!(!idx.is_empty());
        assert!(idx.has_any(&["nf_conntrack_ftp"]), "exact symbol match");
        assert!(idx.has_any(&["nf_nat_ftp"]), "prefix symbol match");
        assert!(idx.has_any(&["nft_meta_bridge"]), "exact symbol match for bridge meta");
        assert!(idx.has_any(&["some_helper"]), "module tag lookup by module name");
        assert!(!idx.has_any(&["nf_conntrack_sip", "nf_nat_sip"]));
        assert!(!idx.has_any(&[]));
        let empty = KallsymsIndex::parse("");
        assert!(empty.is_empty());
        assert!(!empty.has_any(&["anything"]));
        let mod_only = KallsymsIndex::parse("0000000000000000 t helper\t[only_module]\n");
        assert!(mod_only.has_any(&["only_module"]), "module tag match must resolve the owner module");
        assert!(!mod_only.has_any(&["only_mod"]), "module tag match is exact, not prefix");
    }

    #[test]
    fn disk_ko_index_collects_nested_modules_once() {
        let root = PathBuf::from(format!(
            "/tmp/ferro_sec_guard_koidx_{}_{}",
            std::process::id(),
            &random_hex_token()[..6]
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("lib/modules/7.3.10")).unwrap();
        fs::write(root.join("lib/modules/7.3.10/nf_conntrack_ftp.ko"), b"").unwrap();
        fs::write(root.join("lib/modules/7.3.10/readme.txt"), b"").unwrap();
        let idx = DiskKoIndex::scan(Some(&root));
        assert!(idx.contains("nf_conntrack_ftp"));
        assert!(!idx.contains("readme.txt"));
        assert!(!idx.contains("nf_conntrack_sip"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn kernel_config_target_mk_and_three_defconfigs_stay_in_lockstep() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../..")
            .canonicalize()
            .expect("resolve repo root");

        let kcfg = fs::read_to_string(repo_root.join("target/linux/zte/zx279133/config-7.3"))
            .expect("read config-7.3");
        for sym in [
            "CONFIG_NF_CT_PROTO_GRE=y",
            "CONFIG_NF_CONNTRACK_FTP=m",
            "CONFIG_NF_CONNTRACK_SIP=m",
            "CONFIG_NF_CONNTRACK_H323=m",
            "CONFIG_NF_CONNTRACK_PPTP=m",
            "CONFIG_NF_NAT_FTP=m",
            "CONFIG_NF_NAT_SIP=m",
            "CONFIG_NF_NAT_H323=m",
            "CONFIG_NF_NAT_PPTP=m",
            "CONFIG_NF_TABLES_BRIDGE=m",
            "CONFIG_NFT_BRIDGE_META=m",
            "CONFIG_NFT_BRIDGE_REJECT=m",
            "CONFIG_NF_CONNTRACK_BRIDGE=m",
        ] {
            assert!(
                kcfg.lines().any(|l| l.trim() == sym),
                "config-7.3 missing required symbol {sym}"
            );
        }

        let target_mk = fs::read_to_string(repo_root.join("target/linux/zte/zx279133/target.mk"))
            .expect("read target.mk");
        for pkg in [
            "kmod-nf-nathelper",
            "kmod-nf-nathelper-sip",
            "kmod-nf-nathelper-h323",
            "kmod-nf-nathelper-pptp",
            "kmod-nft-bridge",
        ] {
            assert!(
                target_mk.contains(pkg),
                "target.mk DEFAULT_PACKAGES missing {pkg}"
            );
        }

        let defconfigs = [
            "configs/g100s-17n3-istoreos-25.12.defconfig",
            "configs/g100p-17n6-istoreos-25.12.defconfig",
            "configs/g100p-17n3-256m-istoreos-25.12.defconfig",
        ];
        let mut normalized: Vec<Vec<String>> = Vec::new();
        for rel in defconfigs {
            let text = fs::read_to_string(repo_root.join(rel)).expect("read defconfig");
            let lines: Vec<String> = text.lines().map(|s| s.to_string()).collect();
            for req in [
                "CONFIG_PACKAGE_kmod-nft-bridge=y",
                "CONFIG_PACKAGE_kmod-nf-nathelper=y",
                "CONFIG_PACKAGE_kmod-nf-nathelper-h323=y",
                "CONFIG_PACKAGE_kmod-nf-nathelper-pptp=y",
                "CONFIG_PACKAGE_kmod-nf-nathelper-sip=y",
            ] {
                assert!(
                    lines.iter().any(|l| l == req),
                    "{rel} missing required package {req}"
                );
            }
            assert!(
                !lines.iter().any(|l| l == "CONFIG_PACKAGE_kmod-nft-bridge=m"),
                "{rel} must not keep kmod-nft-bridge=m"
            );
            normalized.push(
                lines
                    .into_iter()
                    .filter(|l| !l.starts_with("CONFIG_TARGET_zte_zx279133_DEVICE_"))
                    .collect(),
            );
        }
        assert_eq!(normalized[0], normalized[1], "g100s and g100p-17n6 defconfigs must stay in lockstep");
        assert_eq!(normalized[0], normalized[2], "g100s and g100p-17n3-256m defconfigs must stay in lockstep");
    }
}
