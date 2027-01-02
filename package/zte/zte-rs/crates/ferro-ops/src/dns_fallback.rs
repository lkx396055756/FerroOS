// SPDX-License-Identifier: GPL-2.0-only
//! Keep dnsmasq's upstream set healthy (`ferro-ops dns-fallback`).
//!
//! The watchdog discovers the upstream server(s) that dnsmasq is actually
//! configured to use (UCI `dhcp.@dnsmasq[*].server` plain entries, or the
//! `resolvfile` nameservers when `noresolv` is unset) and probes them with a
//! real UDP DNS A query.
//!
//! - Any configured upstream answers: the `--servers-file` contains no
//!   `server=` entries, so dnsmasq resolves exclusively through the configured
//!   upstream(s) (no ISP DNS leak).
//! - None of the configured upstreams answer (or none are configured): the
//!   WAN-provided nameservers (from `/tmp/resolv.conf.ppp`,
//!   `/tmp/resolv.conf.d/resolv.conf.auto`, `/tmp/resolv.conf.auto`) are
//!   written **in place** (same inode: dnsmasq's jail bind-mounts this file)
//!   to `/tmp/ferro-dns-upstreams.servers` and dnsmasq is told to re-read it
//!   via `/etc/init.d/dnsmasq reload` (SIGHUP when config is unchanged).
//! - Configured upstream(s) recover: the fallback entries are cleared again.
//!
//! Two consecutive probe results are required before switching state, so a
//! short ADH restart at boot or a single lost UDP packet does not flap the
//! fallback list.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferro_common::uci::UciPackage;
use zte_sys::json::JsonWriter;

use crate::resolve_root;

pub const DEFAULT_SERVER_FILE: &str = "/tmp/ferro-dns-upstreams.servers";
pub const DHCP_UCI: &str = "/etc/config/dhcp";
pub const DEFAULT_RESOLVFILE: &str = "/tmp/resolv.conf.d/resolv.conf.auto";
pub const DEFAULT_PROBE_HOST: &str = "www.baidu.com";
pub const DEFAULT_POLL_MS: u64 = 3_000;
pub const DEFAULT_TIMEOUT_MS: u64 = 1_500;
pub const FAIL_THRESHOLD: u32 = 2;
pub const OK_THRESHOLD: u32 = 2;

const PRIMARY_ONLY_HEADER: &str =
    "# managed by ferro-dns-fallback: primary upstream only\n";
const FALLBACK_HEADER: &str =
    "# managed by ferro-dns-fallback: primary upstream unavailable -> WAN DNS\n";
const WAN_RESOLV_FILES: &[&str] = &[
    "/tmp/resolv.conf.ppp",
    "/tmp/resolv.conf.d/resolv.conf.auto",
    "/tmp/resolv.conf.auto",
];

fn server_path(root: &Path) -> PathBuf {
    resolve_root(root, DEFAULT_SERVER_FILE)
}

/// Parse `nameserver <ip>` entries, keeping only non-loopback/link-local addresses.
pub fn parse_resolv_nameservers(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut cols = line.split_ascii_whitespace();
        if !cols
            .next()
            .is_some_and(|c| c.eq_ignore_ascii_case("nameserver"))
        {
            continue;
        }
        let Some(tok) = cols.next() else { continue };
        let Ok(ip) = tok.parse::<IpAddr>() else {
            continue;
        };
        if !usable_wan_dns(ip) || out.contains(&ip) {
            continue;
        }
        out.push(ip);
    }
    out
}

fn usable_wan_dns(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || link_local)
        }
    }
}

/// Collect WAN-provided nameservers, bypassing dnsmasq/ADH's system resolver.
pub fn wan_dns_servers(root: &Path) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for rel in WAN_RESOLV_FILES {
        let Ok(raw) = fs::read_to_string(resolve_root(root, rel)) else {
            continue;
        };
        for ip in parse_resolv_nameservers(&raw) {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Parse one dnsmasq `server=` value into `(ip, port)` for a plain
/// (non-domain-specific) upstream entry.  Returns `None` for `/domain/...`
/// scoped entries, hostnames, or values without an address.
pub fn parse_dnsmasq_server_spec(spec: &str) -> Option<(IpAddr, u16)> {
    let spec = spec.trim();
    if spec.is_empty() || spec.starts_with('/') {
        return None;
    }
    // Drop optional `@source-interface` / `@source-ip` suffix.
    let spec = spec.split('@').next().unwrap_or(spec);
    let (addr_part, port) = match spec.rsplit_once('#') {
        Some((addr, port)) => {
            let port = port.trim().parse::<u16>().ok()?;
            (addr, port)
        }
        None => (spec, 53u16),
    };
    let addr_part = addr_part.trim();
    let addr_part = addr_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(addr_part);
    let ip = addr_part.parse::<IpAddr>().ok()?;
    if !usable_wan_dns(ip) && !ip.is_loopback() {
        return None;
    }
    Some((ip, port))
}

/// Upstream servers that dnsmasq is configured to use.
///
/// Reads enabled `config dnsmasq` sections from `/etc/config/dhcp`: plain
/// `list server` / `option server` entries first; if none exist and
/// `noresolv` is not enabled, the `resolvfile` nameservers (WAN DNS) are the
/// effective upstreams.  Our own `--servers-file` fallback list is never
/// included, so the probe cannot self-sustain once fallback is active.
pub fn configured_upstreams(root: &Path) -> Vec<(IpAddr, u16)> {
    fn push_unique(out: &mut Vec<(IpAddr, u16)>, v: (IpAddr, u16)) {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    let raw = fs::read_to_string(resolve_root(root, DHCP_UCI)).unwrap_or_default();
    let pkg = UciPackage::parse(&raw);
    let mut uses_resolvfile = false;
    for sec in pkg.sections_of_type("dnsmasq") {
        if sec
            .get("disabled")
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
        {
            continue;
        }
        let mut servers: Vec<String> = sec
            .get_list("server")
            .into_iter()
            .map(str::to_string)
            .collect();
        if let Some(single) = sec.get("server") {
            servers.push(single.to_string());
        }
        for spec in servers {
            if let Some(v) = parse_dnsmasq_server_spec(&spec) {
                push_unique(&mut out, v);
            }
        }
        let noresolv = sec
            .get("noresolv")
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"));
        if !noresolv {
            let resolvfile = sec
                .get("resolvfile")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or(DEFAULT_RESOLVFILE);
            if fs::read_to_string(resolve_root(root, resolvfile))
                .ok()
                .is_some_and(|t| !parse_resolv_nameservers(&t).is_empty())
            {
                uses_resolvfile = true;
            }
        }
    }
    if out.is_empty() && uses_resolvfile {
        // Effective upstreams come from the resolvfile (typically WAN DNS).
        let mut files = Vec::new();
        for sec in pkg.sections_of_type("dnsmasq") {
            let noresolv = sec
                .get("noresolv")
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"));
            if noresolv {
                continue;
            }
            let resolvfile = sec
                .get("resolvfile")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or(DEFAULT_RESOLVFILE)
                .to_string();
            if !files.contains(&resolvfile) {
                files.push(resolvfile);
            }
        }
        for rel in files {
            if let Ok(text) = fs::read_to_string(resolve_root(root, &rel)) {
                for ip in parse_resolv_nameservers(&text) {
                    push_unique(&mut out, (ip, 53));
                }
            }
        }
    }
    out
}

/// True when at least one configured upstream in `upstreams` answers a real A query.
pub fn probe_upstreams(upstreams: &[(IpAddr, u16)], probe_host: &str, timeout: Duration) -> bool {
    upstreams
        .iter()
        .any(|(ip, port)| udp_query_a(*ip, *port, probe_host, timeout))
}

/// True when at least one configured dnsmasq upstream answers a real A query.
pub fn probe_configured_upstreams(root: &Path, probe_host: &str, timeout: Duration) -> bool {
    probe_upstreams(&configured_upstreams(root), probe_host, timeout)
}

/// Content for dnsmasq's `--servers-file`.  When `fallback` is false (or no
/// WAN nameservers are known) the file carries no `server=` directive, so
/// dnsmasq only uses the primary upstream from the main configuration.
pub fn render_servers_file(fallback: bool, servers: &[IpAddr]) -> String {
    if fallback && !servers.is_empty() {
        let mut out = String::from(FALLBACK_HEADER);
        for ip in servers {
            out.push_str("server=");
            out.push_str(&ip.to_string());
            out.push('\n');
        }
        out
    } else {
        String::from(PRIMARY_ONLY_HEADER)
    }
}

/// True when the servers-file currently holds at least one `server=` entry.
pub fn servers_file_active(content: &str) -> bool {
    content.lines().any(|l| l.trim_start().starts_with("server="))
}

/// Nameservers currently listed in the servers-file (for status output/tests).
pub fn servers_from_file(content: &str) -> Vec<IpAddr> {
    content
        .lines()
        .filter_map(|l| l.trim().strip_prefix("server="))
        .filter_map(|ip| ip.parse::<IpAddr>().ok())
        .collect()
}

pub fn read_servers_file(root: &Path) -> String {
    fs::read_to_string(server_path(root)).unwrap_or_default()
}

/// Write the servers-file in place (truncate + write, never rename) so the
/// bind-mounted inode inside dnsmasq's procd jail observes the new content.
/// Returns `Ok(true)` only when the content actually changed.
pub fn write_servers_file_in_place(root: &Path, content: &str) -> Result<bool, String> {
    let path = server_path(root);
    let current = fs::read_to_string(&path).unwrap_or_default();
    if current == content {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    let _ = f.sync_all();
    Ok(true)
}

fn fresh_dns_id() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mixed = (nanos as u64) ^ ((std::process::id() as u64).wrapping_mul(0x9e37_79b9));
    (mixed ^ (mixed >> 16)) as u16
}

/// Minimal recursive DNS A-record query (header + QNAME + QTYPE A + QCLASS IN).
pub fn build_dns_a_query(id: u16, host: &str) -> Option<Vec<u8>> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(12 + host.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Some(out)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return (pos + 1 < buf.len()).then_some(pos + 2);
        }
        if len & 0xc0 != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
        if pos > buf.len() {
            return None;
        }
    }
}

/// Matching ID, QR=1, RCODE=NOERROR and at least one A (type 1) answer.
pub fn dns_response_has_a(resp: &[u8], id: u16) -> bool {
    if resp.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != id {
        return false;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return false;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if an == 0 {
        return false;
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(resp, pos) else {
            return false;
        };
        let Some(next) = next.checked_add(4) else {
            return false;
        };
        if next > resp.len() {
            return false;
        }
        pos = next;
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(resp, pos) else {
            return false;
        };
        if next + 10 > resp.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let Some(end) = next.checked_add(10 + rdlen) else {
            return false;
        };
        if end > resp.len() {
            return false;
        }
        if rtype == 1 && rdlen == 4 {
            return true;
        }
        pos = end;
    }
    false
}

fn udp_query_a(server: IpAddr, port: u16, host: &str, timeout: Duration) -> bool {
    let id = fresh_dns_id();
    let Some(query) = build_dns_a_query(id, host) else {
        return false;
    };
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(sock) = UdpSocket::bind(bind) else {
        return false;
    };
    if sock.set_read_timeout(Some(timeout)).is_err() {
        return false;
    }
    if sock.send_to(&query, SocketAddr::new(server, port)).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok((n, _)) = sock.recv_from(&mut buf) else {
        return false;
    };
    dns_response_has_a(&buf[..n], id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hysteresis {
    pub fallback: bool,
    ok_run: u32,
    fail_run: u32,
}

impl Hysteresis {
    pub fn new(initial_fallback: bool) -> Self {
        Self {
            fallback: initial_fallback,
            ok_run: 0,
            fail_run: 0,
        }
    }

    /// Switch to fallback immediately (used when dnsmasq has no configured
    /// upstream at all).  Returns `true` when the state changed.
    pub fn force_fallback(&mut self) -> bool {
        self.ok_run = 0;
        self.fail_run = FAIL_THRESHOLD;
        let changed = !self.fallback;
        self.fallback = true;
        changed
    }

    /// Feed one probe result; returns `Some(new_fallback)` on a state change.
    pub fn observe(&mut self, healthy: bool) -> Option<bool> {
        if healthy {
            self.fail_run = 0;
            self.ok_run = self.ok_run.saturating_add(1);
            if self.fallback && self.ok_run >= OK_THRESHOLD {
                self.fallback = false;
                return Some(false);
            }
        } else {
            self.ok_run = 0;
            self.fail_run = self.fail_run.saturating_add(1);
            if !self.fallback && self.fail_run >= FAIL_THRESHOLD {
                self.fallback = true;
                return Some(true);
            }
        }
        None
    }
}

fn log_notice(msg: &str) {
    let _ = Command::new("/usr/bin/logger")
        .args(["-t", "ferro-dns-fallback", "-p", "daemon.notice", msg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    eprintln!("ferro-dns-fallback: {msg}");
}

fn reload_dnsmasq() -> bool {
    let init = Path::new("/etc/init.d/dnsmasq");
    if !init.exists() {
        return false;
    }
    init.status_quiet()
}

trait StatusQuiet {
    fn status_quiet(&self) -> bool;
}

impl StatusQuiet for Path {
    fn status_quiet(&self) -> bool {
        Command::new(self)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// One watch step.  `state` holds the hysteresis counters; returns the new
/// fallback state after syncing the servers-file (and reloading dnsmasq when
/// its content changed).
pub fn watch_step(
    root: &Path,
    probe_host: &str,
    timeout: Duration,
    state: &mut Hysteresis,
    reload: bool,
) -> Result<bool, String> {
    let upstreams = configured_upstreams(root);
    if upstreams.is_empty() {
        // No upstream configured at all: dnsmasq has nowhere to resolve, so
        // use WAN/ISP DNS immediately without waiting for probe failures.
        if state.force_fallback() {
            log_notice("no dnsmasq upstream configured; enabling WAN DNS fallback");
        }
    } else {
        let healthy = probe_upstreams(&upstreams, probe_host, timeout);
        if let Some(now_fallback) = state.observe(healthy) {
            if now_fallback {
                log_notice("configured dnsmasq upstream unavailable; enabling WAN DNS fallback");
            } else {
                log_notice("configured dnsmasq upstream recovered; disabling WAN DNS fallback");
            }
        }
    }
    let desired = if state.fallback {
        let servers = wan_dns_servers(root);
        if servers.is_empty() {
            None
        } else {
            Some(render_servers_file(true, &servers))
        }
    } else {
        Some(render_servers_file(false, &[]))
    };
    if let Some(content) = desired {
        if write_servers_file_in_place(root, &content)? {
            if reload && !reload_dnsmasq() {
                log_notice("dnsmasq reload failed while applying upstream list");
            }
        }
    }
    Ok(state.fallback)
}

pub fn run_watch(root: &Path, probe_host: &str, timeout_ms: u64, poll_ms: u64) -> Result<(), String> {
    let timeout = Duration::from_millis(timeout_ms.max(200));
    let poll = Duration::from_millis(poll_ms.max(500));
    let initial = servers_file_active(&read_servers_file(root));
    let mut state = Hysteresis::new(initial);
    loop {
        let _ = watch_step(root, probe_host, timeout, &mut state, true)?;
        std::thread::sleep(poll);
    }
}

fn usage() -> &'static str {
    "Usage: ferro-ops dns-fallback <watch|probe|status|apply-primary|apply-fallback> [options]\n\
\n\
Options:\n\
  --root <dir>          Alternate sysroot for offline testing\n\
  --probe-host <host>   Probe host name (default: www.baidu.com)\n\
  --poll-ms <ms>        Watch poll interval in milliseconds (default: 3000)\n\
  --timeout-ms <ms>     DNS probe timeout in milliseconds (default: 1500)\n"
}

pub fn run_cli(args: &[String]) -> i32 {
    let Some(subcmd) = args.first().map(String::as_str) else {
        eprint!("{}", usage());
        return 2;
    };
    if matches!(subcmd, "-h" | "--help" | "help") {
        print!("{}", usage());
        return 0;
    }
    let mut root = PathBuf::from("/");
    let mut probe_host = DEFAULT_PROBE_HOST.to_string();
    let mut poll_ms = DEFAULT_POLL_MS;
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("dns-fallback: --root requires a path");
                    return 2;
                };
                root = PathBuf::from(v);
            }
            "--probe-host" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("dns-fallback: --probe-host requires a value");
                    return 2;
                };
                probe_host = v.clone();
            }
            "--poll-ms" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("dns-fallback: --poll-ms requires an integer");
                    return 2;
                };
                poll_ms = v;
            }
            "--timeout-ms" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("dns-fallback: --timeout-ms requires an integer");
                    return 2;
                };
                timeout_ms = v;
            }
            other => {
                eprintln!("dns-fallback: unknown option '{other}'\n{}", usage());
                return 2;
            }
        }
        i += 1;
    }
    let timeout = Duration::from_millis(timeout_ms.max(200));
    match subcmd {
        "watch" => match run_watch(&root, &probe_host, timeout_ms, poll_ms) {
            Ok(_) => 0,
            Err(e) => {
                eprintln!("dns-fallback watch failed: {e}");
                1
            }
        },
        "probe" => {
            let upstreams = configured_upstreams(&root);
            let ok = probe_configured_upstreams(&root, &probe_host, timeout);
            let list = upstreams
                .iter()
                .map(|(ip, port)| format!("{ip}#{port}"))
                .collect::<Vec<_>>()
                .join(",");
            println!("upstream_ok={} upstreams={}", if ok { "1" } else { "0" }, list);
            if ok { 0 } else { 1 }
        }
        "status" => {
            let upstreams = configured_upstreams(&root);
            let ok = probe_configured_upstreams(&root, &probe_host, timeout);
            let content = read_servers_file(&root);
            let servers = servers_from_file(&content);
            let mut w = JsonWriter::with_capacity(320);
            w.begin_obj();
            w.kv_bool("upstream_ok", ok);
            w.key_arr("upstreams");
            for (ip, port) in &upstreams {
                w.val_str(&format!("{ip}#{port}"));
            }
            w.end_arr();
            w.kv_bool("fallback_active", servers_file_active(&content));
            w.key_arr("servers");
            for ip in &servers {
                w.val_str(&ip.to_string());
            }
            w.end_arr();
            w.kv_str("server_file", DEFAULT_SERVER_FILE);
            w.end_obj();
            println!("{}", w.into_string());
            0
        }
        "apply-primary" => {
            match write_servers_file_in_place(&root, &render_servers_file(false, &[])) {
                Ok(changed) => {
                    if changed && !reload_dnsmasq() {
                        eprintln!("dns-fallback: dnsmasq reload failed");
                        return 1;
                    }
                    0
                }
                Err(e) => {
                    eprintln!("dns-fallback: {e}");
                    1
                }
            }
        }
        "apply-fallback" => {
            let servers = wan_dns_servers(&root);
            if servers.is_empty() {
                eprintln!("dns-fallback: no WAN nameservers found");
                return 1;
            }
            match write_servers_file_in_place(&root, &render_servers_file(true, &servers)) {
                Ok(changed) => {
                    if changed && !reload_dnsmasq() {
                        eprintln!("dns-fallback: dnsmasq reload failed");
                        return 1;
                    }
                    0
                }
                Err(e) => {
                    eprintln!("dns-fallback: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("dns-fallback: unknown subcommand '{other}'\n{}", usage());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn tmp_root(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ferro-dns-fallback-{name}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_resolv_and_collect_wan_nameservers() {
        let root = tmp_root("resolv");
        fs::create_dir_all(root.join("tmp/resolv.conf.d")).unwrap();
        fs::write(
            root.join("tmp/resolv.conf.ppp"),
            "nameserver 202.101.172.35\nnameserver 202.101.172.46\n",
        )
        .unwrap();
        fs::write(
            root.join("tmp/resolv.conf.d/resolv.conf.auto"),
            "# Interface wan_6\nnameserver 127.0.0.1\nnameserver ::1\nnameserver 240e:1c:200::1\nnameserver 202.101.172.35\nnameserver fe80::1\n",
        )
        .unwrap();
        let got = wan_dns_servers(&root);
        assert_eq!(
            got,
            vec![
                "202.101.172.35".parse::<IpAddr>().unwrap(),
                "202.101.172.46".parse::<IpAddr>().unwrap(),
                "240e:1c:200::1".parse::<IpAddr>().unwrap(),
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn servers_file_renders_empty_primary_and_active_fallback() {
        let primary = render_servers_file(false, &[]);
        assert!(!servers_file_active(&primary));
        assert!(servers_from_file(&primary).is_empty());
        let servers: Vec<IpAddr> = vec![
            "202.101.172.35".parse().unwrap(),
            "202.101.172.46".parse().unwrap(),
        ];
        let fb = render_servers_file(true, &servers);
        assert!(servers_file_active(&fb));
        assert_eq!(servers_from_file(&fb), servers);
        assert!(fb.contains("server=202.101.172.35\n"));
        // Fallback requested but no WAN DNS available -> primary only.
        let none = render_servers_file(true, &[]);
        assert!(!servers_file_active(&none));
    }

    #[test]
    fn write_in_place_keeps_inode_and_reports_changes() {
        let root = tmp_root("inplace");
        let init = render_servers_file(false, &[]);
        assert!(write_servers_file_in_place(&root, &init).unwrap());
        assert!(!write_servers_file_in_place(&root, &init).unwrap());
        let path = server_path(&root);
        let ino_before = fs::metadata(&path).unwrap().ino();
        let fb = render_servers_file(
            true,
            &["202.101.172.35".parse::<IpAddr>().unwrap()],
        );
        assert!(write_servers_file_in_place(&root, &fb).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().ino(), ino_before);
        assert_eq!(fs::read_to_string(&path).unwrap(), fb);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dns_query_and_response_wire_format() {
        let id = 0x1234u16;
        let q = build_dns_a_query(id, "downloads.openwrt.org").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &q[12..],
            b"\x09downloads\x07openwrt\x03org\x00\x00\x01\x00\x01"
        );
        assert_eq!(q.len(), 39);
        let mut resp = Vec::new();
        resp.extend_from_slice(&q[0..2]);
        resp.extend_from_slice(&[0x81, 0x80]);
        resp.extend_from_slice(&[0x00, 0x01]);
        resp.extend_from_slice(&[0x00, 0x02]);
        resp.extend_from_slice(&[0, 0, 0, 0]);
        resp.extend_from_slice(&q[12..]);
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x02, 0xc0, 0x0c]);
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4]);
        assert!(dns_response_has_a(&resp, id));
        assert!(!dns_response_has_a(&resp, id.wrapping_add(1)));
        let mut servfail = resp.clone();
        servfail[3] = 0x82; // RCODE=2 (SERVFAIL)
        assert!(!dns_response_has_a(&servfail, id));
    }

    #[test]
    fn udp_query_roundtrip_with_local_dns_server() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = sock.recv_from(&mut buf).unwrap();
            let req = &buf[..n];
            let mut resp = Vec::new();
            resp.extend_from_slice(&req[0..2]);
            resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            resp.extend_from_slice(&req[12..]);
            resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
            sock.send_to(&resp, peer).unwrap();
        });
        assert!(udp_query_a(
            "127.0.0.1".parse().unwrap(),
            port,
            "example.com",
            Duration::from_millis(800)
        ));
        srv.join().unwrap();
    }

    #[test]
    fn parse_dnsmasq_server_spec_handles_ports_ipv6_and_scoped_entries() {
        assert_eq!(
            parse_dnsmasq_server_spec("127.0.0.1#5353"),
            Some(("127.0.0.1".parse().unwrap(), 5353))
        );
        assert_eq!(
            parse_dnsmasq_server_spec("223.5.5.5"),
            Some(("223.5.5.5".parse().unwrap(), 53))
        );
        assert_eq!(
            parse_dnsmasq_server_spec("[240e:1c:200::1]#5353"),
            Some(("240e:1c:200::1".parse().unwrap(), 5353))
        );
        assert_eq!(
            parse_dnsmasq_server_spec("8.8.8.8@eth0"),
            Some(("8.8.8.8".parse().unwrap(), 53))
        );
        assert_eq!(parse_dnsmasq_server_spec("/corp.example/10.0.0.1"), None);
        assert_eq!(parse_dnsmasq_server_spec("dns.example.com"), None);
        assert_eq!(parse_dnsmasq_server_spec(""), None);
    }

    #[test]
    fn configured_upstreams_reads_uci_servers_and_resolvfile_fallback() {
        let root = tmp_root("uci");
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/dhcp"),
            "config dnsmasq\n\toption noresolv '1'\n\tlist server '127.0.0.1#5353'\n\tlist server '223.5.5.5'\n",
        )
        .unwrap();
        assert_eq!(
            configured_upstreams(&root),
            vec![
                ("127.0.0.1".parse::<IpAddr>().unwrap(), 5353),
                ("223.5.5.5".parse::<IpAddr>().unwrap(), 53),
            ]
        );

        // No configured server + noresolv=1 -> no upstream (watchdog falls back to WAN DNS).
        fs::write(
            root.join("etc/config/dhcp"),
            "config dnsmasq\n\toption noresolv '1'\n",
        )
        .unwrap();
        assert!(configured_upstreams(&root).is_empty());

        // noresolv=0 -> effective upstreams come from the resolvfile.
        fs::create_dir_all(root.join("tmp/resolv.conf.d")).unwrap();
        fs::write(
            root.join("tmp/resolv.conf.d/resolv.conf.auto"),
            "nameserver 202.101.172.35\nnameserver 240e:1c:200::1\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/dhcp"),
            "config dnsmasq\n\toption noresolv '0'\n\toption resolvfile '/tmp/resolv.conf.d/resolv.conf.auto'\n",
        )
        .unwrap();
        assert_eq!(
            configured_upstreams(&root),
            vec![
                ("202.101.172.35".parse::<IpAddr>().unwrap(), 53),
                ("240e:1c:200::1".parse::<IpAddr>().unwrap(), 53),
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_configured_upstream_enables_wan_fallback_immediately() {
        let root = tmp_root("no-upstream");
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/dhcp"),
            "config dnsmasq\n\toption noresolv '1'\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::write(
            root.join("tmp/resolv.conf.ppp"),
            "nameserver 202.101.172.35\n",
        )
        .unwrap();
        let mut state = Hysteresis::new(false);
        assert!(watch_step(&root, "www.baidu.com", Duration::from_millis(200), &mut state, false).unwrap());
        let content = read_servers_file(&root);
        assert!(servers_file_active(&content));
        assert_eq!(
            servers_from_file(&content),
            vec!["202.101.172.35".parse::<IpAddr>().unwrap()]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hysteresis_requires_two_consecutive_probes() {
        let mut h = Hysteresis::new(false);
        assert_eq!(h.observe(false), None); // 1 failure: stay primary
        assert_eq!(h.observe(true), None); // transient failure reset
        assert_eq!(h.observe(false), None);
        assert_eq!(h.observe(false), Some(true)); // 2 failures -> fallback
        assert_eq!(h.observe(true), None); // 1 success: keep fallback until stable
        assert_eq!(h.observe(false), None);
        assert_eq!(h.observe(true), None);
        assert_eq!(h.observe(true), Some(false)); // 2 successes -> primary
    }
}
