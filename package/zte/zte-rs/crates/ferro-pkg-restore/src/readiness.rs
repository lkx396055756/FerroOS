// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven readiness gate (IPv4/IPv6 route, DNS resolution, clock/TLS, overlay space),
//! bounded 3-step backoff, and injectable `SystemOps` for offline host tests.

use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use crate::apk;
use crate::state::{now_unix_secs, resolve_sysroot};

pub const MIN_OVERLAY_FREE_BYTES: u64 = 12 * 1024 * 1024;
pub const MIN_OVERLAY_FREE_BYTES_PROXY: u64 = 24 * 1024 * 1024;

/// Bounded 3-step backoff schedule: 5s -> 15s -> 45s (±10% jitter, total strictly < 65s).
pub const BACKOFF_BASE_MS: [u64; 3] = [5_000, 15_000, 45_000];
pub const BACKOFF_MAX_TOTAL_MS: u64 = 64_900;

/// Minimum sane fallback epoch when neither `/var/state/ntp_last_sync` nor `openwrt_release` exists.
const FALLBACK_MIN_EPOCH: u64 = 1_700_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn err(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    pub fn success(&self) -> bool {
        self.exit_code == 0
    }

    pub fn combined(&self) -> String {
        if self.stdout.is_empty() {
            self.stderr.clone()
        } else if self.stderr.is_empty() {
            self.stdout.clone()
        } else {
            format!("{}\n{}", self.stdout, self.stderr)
        }
    }
}

/// Injectable OS abstraction so unit tests can mock routing, DNS, clock, overlay space,
/// sleeping, and command execution (`apk`, init scripts, `kmodloader`, `block`) offline.
pub trait SystemOps {
    fn has_default_route(&self, sysroot: &Path) -> bool;
    fn resolve_host(&self, host: &str) -> bool;
    /// Fallback resolver used when the system resolver depends on a local
    /// service that may itself be a pending package (e.g. dnsmasq forwards to
    /// AdGuard Home on 127.0.0.1#5353).  Production probes WAN-provided
    /// nameservers directly; mocks keep the default `false`.
    fn resolve_host_wan_fallback(&self, _sysroot: &Path, _host: &str) -> bool {
        false
    }
    fn now_unix_secs(&self) -> u64;
    fn overlay_avail_bytes(&self, sysroot: &Path) -> Option<u64>;
    fn sleep(&self, duration: Duration);
    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String>;
}

/// Production implementation operating against real `/proc`, DNS, `statvfs`, and subprocesses.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystemOps;

impl SystemOps for RealSystemOps {
    fn has_default_route(&self, sysroot: &Path) -> bool {
        check_proc_default_route(sysroot)
    }

    fn resolve_host(&self, host: &str) -> bool {
        (host, 443)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
    }

    fn resolve_host_wan_fallback(&self, sysroot: &Path, host: &str) -> bool {
        wan_dns_servers(sysroot)
            .into_iter()
            .take(4)
            .any(|server| udp_dns_a_query(server, host))
    }

    fn now_unix_secs(&self) -> u64 {
        now_unix_secs()
    }

    fn overlay_avail_bytes(&self, sysroot: &Path) -> Option<u64> {
        let overlay = resolve_sysroot(sysroot, "/overlay");
        if overlay.exists() {
            fs_avail_bytes(&overlay).or_else(|| fs_avail_bytes(sysroot))
        } else {
            fs_avail_bytes(sysroot)
        }
    }

    fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            thread::sleep(duration);
        }
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String> {
        let out = Command::new(program)
            .args(args)
            .env_remove("LD_PRELOAD")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn {program}: {e}"))?;
        Ok(CmdOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Zero-fork check of `<sysroot>/proc/net/route` (IPv4) OR `<sysroot>/proc/net/ipv6_route` (IPv6).
pub fn check_proc_default_route(sysroot: &Path) -> bool {
    if let Ok(v4) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/net/route")) {
        if has_ipv4_default_route(&v4) {
            return true;
        }
    }
    if let Ok(v6) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/net/ipv6_route")) {
        if has_ipv6_default_route(&v6) {
            return true;
        }
    }
    false
}

/// Parse Linux `/proc/net/route` for an active (`RTF_UP`) non-loopback IPv4 default route.
pub fn has_ipv4_default_route(proc_net_route: &str) -> bool {
    for line in proc_net_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let mask_ok = cols.get(7).is_none_or(|m| *m == "00000000");
        if iface != "lo" && dest == "00000000" && mask_ok && (flags & 0x1) != 0 {
            return true;
        }
    }
    false
}

/// Parse Linux `/proc/net/ipv6_route` for an active (`RTF_UP`, non-`RTF_REJECT`) non-loopback IPv6 default route.
pub fn has_ipv6_default_route(proc_net_ipv6_route: &str) -> bool {
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0020_0000;
    for line in proc_net_ipv6_route.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dest = cols[0];
        let prefix_len = cols[1];
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        let dev = cols[9];
        if dev != "lo"
            && dest == "00000000000000000000000000000000"
            && prefix_len == "00"
            && (flags & RTF_UP) != 0
            && (flags & RTF_REJECT) == 0
        {
            return true;
        }
    }
    false
}

/// Verify at least one active repository hostname resolves via DNS (`ToSocketAddrs`).
///
/// If the system resolver fails, retry against WAN-provided nameservers parsed
/// from `/tmp/resolv.conf.ppp` / `/tmp/resolv.conf.d/resolv.conf.auto`.  This
/// breaks the bootstrap deadlock where dnsmasq is configured `no-resolv` with
/// only `server=127.0.0.1#5353` (AdGuard Home) while `adguardhome` itself is
/// the pending package that needs to be restored after sysupgrade.
pub fn check_repo_dns_ready(sysroot: &Path, ops: &dyn SystemOps) -> bool {
    let mut hosts = apk::parse_repo_hosts(sysroot);
    if hosts.is_empty() {
        hosts.push("downloads.openwrt.org".to_string());
        hosts.push("heroicus.github.io".to_string());
    }
    hosts.iter().any(|h| ops.resolve_host(h))
        || hosts
            .iter()
            .any(|h| ops.resolve_host_wan_fallback(sysroot, h))
}

/// Parse `nameserver <ip>` entries from a resolv.conf body, keeping only
/// non-loopback / non-link-local / non-multicast addresses (deduplicated).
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
            let first = v6.segments()[0];
            let link_local = (first & 0xffc0) == 0xfe80;
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || link_local)
        }
    }
}

/// Collect WAN-provided non-loopback nameservers, bypassing the local
/// dnsmasq/AdGuardHome system resolver.
pub fn wan_dns_servers(sysroot: &Path) -> Vec<IpAddr> {
    const CANDIDATES: &[&str] = &[
        "/tmp/resolv.conf.ppp",
        "/tmp/resolv.conf.d/resolv.conf.auto",
        "/tmp/resolv.conf.auto",
        "/etc/resolv.conf",
    ];
    let mut out = Vec::new();
    for rel in CANDIDATES {
        let Ok(raw) = fs::read_to_string(resolve_sysroot(sysroot, rel)) else {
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

fn fresh_dns_id() -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mixed = (nanos as u64) ^ ((std::process::id() as u64).wrapping_mul(0x9e37_79b9));
    (mixed ^ (mixed >> 16)) as u16
}

/// Build a minimal recursive DNS A-record query (header + QNAME + QTYPE + QCLASS).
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

/// Validate a DNS response: matching ID, QR=1, RCODE=NOERROR, and at least one
/// A (type 1, 4-byte rdata) answer record.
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

fn udp_dns_a_query(server: IpAddr, host: &str) -> bool {
    let id = fresh_dns_id();
    let Some(query) = build_dns_a_query(id, host) else {
        return false;
    };
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(sock) = UdpSocket::bind(bind) else {
        return false;
    };
    if sock
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .is_err()
    {
        return false;
    }
    if sock.send_to(&query, SocketAddr::new(server, 53)).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok((n, _)) = sock.recv_from(&mut buf) else {
        return false;
    };
    dns_response_has_a(&buf[..n], id)
}

/// Verify wall-clock validity before HTTPS `apk` calls:
/// `/var/state/ntp_last_sync` exists OR `now_secs >= mtime(/rom/etc/openwrt_release)`.
pub fn is_clock_valid(sysroot: &Path, now_secs: u64) -> bool {
    if resolve_sysroot(sysroot, "/var/state/ntp_last_sync").exists() {
        return true;
    }
    for rel in ["rom/etc/openwrt_release", "etc/openwrt_release"] {
        let p = resolve_sysroot(sysroot, rel);
        if let Ok(meta) = fs::metadata(&p) {
            if let Ok(mtime) = meta.modified() {
                if let Ok(dur) = mtime.duration_since(UNIX_EPOCH) {
                    return now_secs >= dur.as_secs();
                }
            }
        }
    }
    now_secs >= FALLBACK_MIN_EPOCH
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessStatus {
    Ready,
    WaitingWan(&'static str),
    WaitingNtp(&'static str),
    NoSpace { avail_bytes: u64, required_bytes: u64 },
}

pub fn required_overlay_bytes(pending_pkgs: &[String]) -> u64 {
    if pending_pkgs.iter().any(|p| apk::is_proxy_pkg(p)) {
        MIN_OVERLAY_FREE_BYTES_PROXY
    } else {
        MIN_OVERLAY_FREE_BYTES
    }
}

/// Evaluate all 4 readiness gates (Route -> DNS -> Clock/TLS -> Overlay Space).
pub fn evaluate_readiness(
    sysroot: &Path,
    pending_pkgs: &[String],
    ops: &dyn SystemOps,
) -> ReadinessStatus {
    if !ops.has_default_route(sysroot) {
        return ReadinessStatus::WaitingWan("no_default_route");
    }
    if !check_repo_dns_ready(sysroot, ops) {
        return ReadinessStatus::WaitingWan("dns_unresolved");
    }
    if !is_clock_valid(sysroot, ops.now_unix_secs()) {
        return ReadinessStatus::WaitingNtp("clock_behind_build_epoch");
    }
    let req = required_overlay_bytes(pending_pkgs);
    if let Some(avail) = ops.overlay_avail_bytes(sysroot) {
        if avail < req {
            return ReadinessStatus::NoSpace {
                avail_bytes: avail,
                required_bytes: req,
            };
        }
    }
    ReadinessStatus::Ready
}

/// Compute bounded ±10% jittered backoff for `step` (`0..3`), guaranteeing
/// each step lies within `[0.9 * base, 1.1 * base]` and cumulative total stays `< 65s`.
pub fn compute_backoff_duration(step: usize, seed: u64, elapsed_ms: u64) -> Duration {
    let base = *BACKOFF_BASE_MS.get(step).unwrap_or(&45_000);
    // Deterministic 64-bit mix (splitmix64 step) yielding offset in [-100, +100] permille.
    let mut z = seed
        .wrapping_add((step as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        .wrapping_add(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let pct_permille = (z % 201) as i64 - 100; // -100..=+100 (-10%..+10%)
    let min_ms = (base * 900) / 1000;
    let max_ms = (base * 1100) / 1000;
    let jittered = ((base as i64 * (1000 + pct_permille)) / 1000)
        .clamp(min_ms as i64, max_ms as i64) as u64;
    let remaining_budget = BACKOFF_MAX_TOTAL_MS.saturating_sub(elapsed_ms);
    let bounded = jittered.min(remaining_budget.max(min_ms));
    Duration::from_millis(bounded)
}

/// Query available bytes on the filesystem containing `path` via Linux `statvfs` (zero fork).
#[cfg(target_os = "linux")]
pub fn fs_avail_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};
    use std::os::unix::ffi::OsStrExt;

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
    if unsafe { statvfs(cpath.as_ptr(), &mut sv) } != 0 || sv.f_blocks == 0 {
        return None;
    }
    let bsize = if sv.f_frsize != 0 {
        sv.f_frsize as u64
    } else {
        sv.f_bsize as u64
    };
    Some(sv.f_bavail.saturating_mul(bsize))
}

#[cfg(not(target_os = "linux"))]
pub fn fs_avail_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp_root(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ferro-pkg-restore-{name}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_resolv_nameservers_filters_loopback_and_dedups() {
        let raw = "# generated\nnameserver 127.0.0.1\nnameserver ::1\n                   nameserver 202.101.172.35\nnameserver 240e:1c:200::1\n                   nameserver fe80::1\nnameserver 169.254.1.1\nnameserver 202.101.172.35\n                   nameserver not-an-ip\n";
        let got = parse_resolv_nameservers(raw);
        assert_eq!(
            got,
            vec![
                "202.101.172.35".parse::<IpAddr>().unwrap(),
                "240e:1c:200::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn wan_dns_servers_reads_ppp_and_auto_files() {
        let root = tmp_root("wan-dns");
        fs::create_dir_all(root.join("tmp/resolv.conf.d")).unwrap();
        fs::write(
            root.join("tmp/resolv.conf.ppp"),
            "nameserver 202.101.172.35\nnameserver 202.101.172.46\n",
        )
        .unwrap();
        fs::write(
            root.join("tmp/resolv.conf.d/resolv.conf.auto"),
            "# Interface wan_6\nnameserver 240e:1c:200::1\nnameserver 202.101.172.35\n",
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
    fn dns_a_query_wire_format() {
        let q = build_dns_a_query(0x1234, "downloads.openwrt.org").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        assert_eq!(&q[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &q[12..],
            b"\x09downloads\x07openwrt\x03org\x00\x00\x01\x00\x01"
        );
        assert_eq!(q.len(), 39);
        assert!(build_dns_a_query(1, "").is_none());
        assert!(build_dns_a_query(1, "a..b").is_none());
    }

    #[test]
    fn dns_response_parses_cname_plus_a_and_rejects_errors() {
        let id = 0x1234u16;
        let q = build_dns_a_query(id, "downloads.openwrt.org").unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&q[0..2]);
        resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
        resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
        resp.extend_from_slice(&[0x00, 0x02]); // ANCOUNT
        resp.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT + ARCOUNT
        resp.extend_from_slice(&q[12..]);
        // CNAME answer: pointer to offset 12, type 5, class 1, ttl 60, rdlen 2, rdata pointer
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x02, 0xc0, 0x0c]);
        // A answer
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4]);
        assert!(dns_response_has_a(&resp, id));
        assert!(!dns_response_has_a(&resp, id.wrapping_add(1)));
        let mut nxdomain = resp.clone();
        nxdomain[3] = 0x83; // RCODE=3
        assert!(!dns_response_has_a(&nxdomain, id));
        let mut no_answer = resp.clone();
        no_answer[7] = 0;
        assert!(!dns_response_has_a(&no_answer, id));
    }

    struct FallbackOps {
        system: bool,
        fallback: bool,
        fallback_calls: std::sync::atomic::AtomicUsize,
    }

    impl SystemOps for FallbackOps {
        fn has_default_route(&self, _sysroot: &Path) -> bool {
            true
        }
        fn resolve_host(&self, _host: &str) -> bool {
            self.system
        }
        fn resolve_host_wan_fallback(&self, _sysroot: &Path, _host: &str) -> bool {
            self.fallback_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.fallback
        }
        fn now_unix_secs(&self) -> u64 {
            1_766_620_500
        }
        fn overlay_avail_bytes(&self, _sysroot: &Path) -> Option<u64> {
            None
        }
        fn sleep(&self, _duration: Duration) {}
        fn run_cmd(&self, _program: &str, _args: &[&str]) -> Result<CmdOutput, String> {
            Err("unused".to_string())
        }
    }

    #[test]
    fn check_repo_dns_ready_uses_wan_fallback_when_system_resolver_fails() {
        let root = tmp_root("dns-fallback");
        let ops = FallbackOps {
            system: false,
            fallback: true,
            fallback_calls: std::sync::atomic::AtomicUsize::new(0),
        };
        assert!(check_repo_dns_ready(&root, &ops));
        assert!(ops.fallback_calls.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        let ops2 = FallbackOps {
            system: false,
            fallback: false,
            fallback_calls: std::sync::atomic::AtomicUsize::new(0),
        };
        assert!(!check_repo_dns_ready(&root, &ops2));
        let ops3 = FallbackOps {
            system: true,
            fallback: false,
            fallback_calls: std::sync::atomic::AtomicUsize::new(0),
        };
        assert!(check_repo_dns_ready(&root, &ops3));
        assert_eq!(ops3.fallback_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&root);
    }
}
