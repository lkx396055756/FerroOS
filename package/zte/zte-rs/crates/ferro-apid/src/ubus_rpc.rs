// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust native OpenWrt `POST /ubus` JSON-RPC 2.0 compatibility layer (`ferro-apid`).
//!
//! Enables Home Assistant (`openwrt_ubus`), OpenWrt Manager, and OpenWrt Companion apps
//! without LuCI, without `uhttpd` on `:80`, and without running `rpcd` (~0 KiB extra RAM).
//!
//! Security guardrails:
//! - Mode controlled by `/etc/config/ferro` (`access.ubus_rpc_mode`: `readonly` [default] | `full` | `off`).
//! - LAN-only peer IP gate (RFC1918 / ULA / Link-Local / Loopback; ISP CGNAT `100.64.0.0/10`,
//!   `192.0.0.0/24`, and WAN rejected with `-32002` / `403` before `OPTIONS` & body parsing).
//! - Anti-CSRF: rejects `Sec-Fetch-Site: cross-site` even without `Origin`/`Referer`; native
//!   clients omitting all three headers pass; browser requests carrying `Origin` or `Referer`
//!   must pass `validate_same_origin_with_proxy()`.
//! - Auth via shared `AuthEngine` (`/etc/shadow` + per-IP brute-force rate limit + `ct_eq`),
//!   strictly rejecting empty root passwords (`-32002`) and invalidating all ubus sessions on
//!   password change.
//! - `file.*` strictly read-only on an exact 8-file allowlist (bounded `.take(128 KiB)` read,
//!   never `file.exec` / write / traversal).

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use ferro_common::uci::UciPackage;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::auth::{validate_same_origin_with_proxy, AuthEngine};
use crate::crypto::random_hex_token;
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::json::{parse_json_value_bounded, JsonValue, MAX_RPC_JSON_DEPTH};
use crate::infra::sys::is_live_openwrt_sysroot;
use crate::infra::uci::parse_uci_str;
use crate::live_hw::{fetch_live_iface_addrs, fetch_wifi_clients_map, run_cmd_capture_timeout};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const ZERO_UBUS_SID: &str = "00000000000000000000000000000000";
pub const MAX_UBUS_BODY_BYTES: usize = 256 * 1024;
pub const MAX_UBUS_BATCH_ITEMS: usize = 32;
pub const MAX_UBUS_LIST_PATTERNS: usize = 32;
const MAX_UBUS_LIST_PATTERN_BYTES: usize = 128;
pub const MAX_UBUS_SESSIONS: usize = 16;
pub const MAX_UBUS_SESSION_DATA_BYTES: usize = 4 * 1024;
pub const DEFAULT_UBUS_TTL_SECS: u64 = 300;
pub const MAX_UBUS_TTL_SECS: u64 = 3600;
const MAX_FILE_READ_BYTES: usize = 128 * 1024;
const UBUS_READ_CACHE_TTL_MS: u64 = 1500;
const UBUS_READ_CACHE_MAX_ENTRIES: usize = 32;

// Standard JSON-RPC 2.0 & uhttpd-mod-ubus error codes
pub const RPC_ERR_PARSE: i64 = -32700;
pub const RPC_ERR_INVALID_REQUEST: i64 = -32600;
pub const RPC_ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const RPC_ERR_INVALID_PARAMS: i64 = -32602;
pub const RPC_ERR_ACCESS_DENIED: i64 = -32002;

// Standard OpenWrt ubus status codes (`libubus.h`)
const UBUS_STATUS_OK: u64 = 0;
const UBUS_STATUS_INVALID_ARGUMENT: u64 = 2;
const UBUS_STATUS_METHOD_NOT_FOUND: u64 = 3;
const UBUS_STATUS_NOT_FOUND: u64 = 4;
const UBUS_STATUS_NO_DATA: u64 = 5;
const UBUS_STATUS_PERMISSION_DENIED: u64 = 6;
const UBUS_STATUS_UNKNOWN_ERROR: u64 = 9;

/// Exact strictly-read-only allowlist for virtual `file.{stat,read}`.
const FILE_READ_ALLOWLIST: &[&str] = &[
    "/proc/net/arp",
    "/tmp/dhcp.leases",
    "/etc/os-release",
    "/etc/openwrt_release",
    "/proc/uptime",
    "/proc/loadavg",
    "/proc/stat",
    "/proc/meminfo",
];

/// Sensitive UCI packages NEVER exposed or writable over `/ubus`.
const UCI_BLOCKED_PACKAGES: &[&str] = &[
    "ferro_vault",
    "shadow",
    "users",
    "rpcd",
];

/// Additional UCI packages blocked from mutation even in `full` mode (auth/access/HTTP plane).
const UCI_WRITE_BLOCKED_PACKAGES: &[&str] = &[
    "ferro_vault",
    "shadow",
    "users",
    "rpcd",
    "dropbear",
    "uhttpd",
    "ferro",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UbusRpcMode {
    ReadOnly,
    Full,
    Off,
}

impl UbusRpcMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "readonly",
            Self::Full => "full",
            Self::Off => "off",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "readonly" | "read_only" | "ro" => Some(Self::ReadOnly),
            "full" | "rw" | "readwrite" => Some(Self::Full),
            "off" | "disabled" | "none" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Read `/etc/config/ferro` (`access.ubus_rpc_mode`), defaulting to [`UbusRpcMode::ReadOnly`].
pub(crate) fn read_ubus_rpc_mode(sysroot: Option<&Path>) -> UbusRpcMode {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let Ok(pkg) = UciPackage::load_or_empty(root, "ferro") else {
        return UbusRpcMode::ReadOnly;
    };
    let raw = pkg
        .get("access", "ubus_rpc_mode")
        .or_else(|| pkg.get("@access[0]", "ubus_rpc_mode"));
    raw.and_then(UbusRpcMode::parse)
        .unwrap_or(UbusRpcMode::ReadOnly)
}

#[derive(Clone, Debug)]
struct UbusSession {
    sid: String,
    timeout: u64,
    last_used_sec: u64,
    expires_at_sec: u64,
    data: BTreeMap<String, JsonValue>,
}

/// Thread-safe bounded `/ubus` RPC session table (max 16 sessions, CSPRNG 32-hex SIDs).
#[derive(Default)]
pub struct UbusSessionStore {
    sessions: Mutex<BTreeMap<String, UbusSession>>,
}

impl UbusSessionStore {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Immediately revoke every active `/ubus` session (called on administrator password change).
    pub fn invalidate_all(&self) -> usize {
        let mut map = self.sessions.lock().unwrap();
        let n = map.len();
        map.clear();
        n
    }

    pub fn active_count(&self, now_sec: u64) -> usize {
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| s.expires_at_sec > now_sec);
        map.len()
    }

    fn issue(&self, username: &str, requested_timeout: Option<u64>, now_sec: u64) -> UbusSession {
        let timeout = requested_timeout
            .unwrap_or(DEFAULT_UBUS_TTL_SECS)
            .clamp(30, MAX_UBUS_TTL_SECS);
        let sid = random_hex_token()[..32].to_string();
        let mut data = BTreeMap::new();
        data.insert(
            "username".to_string(),
            JsonValue::Str(username.to_string()),
        );
        let rec = UbusSession {
            sid: sid.clone(),
            timeout,
            last_used_sec: now_sec,
            expires_at_sec: now_sec.saturating_add(timeout),
            data,
        };
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| s.expires_at_sec > now_sec);
        while map.len() >= MAX_UBUS_SESSIONS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, s)| s.last_used_sec)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            } else {
                break;
            }
        }
        map.insert(sid, rec.clone());
        rec
    }

    fn validate_and_touch(&self, sid: &str, now_sec: u64) -> Option<UbusSession> {
        if sid.len() != 32 || sid == ZERO_UBUS_SID || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| s.expires_at_sec > now_sec);
        let rec = map.get_mut(sid)?;
        rec.last_used_sec = now_sec;
        rec.expires_at_sec = now_sec.saturating_add(rec.timeout);
        Some(rec.clone())
    }

    fn destroy(&self, sid: &str) -> bool {
        self.sessions.lock().unwrap().remove(sid).is_some()
    }

    fn set_values(&self, sid: &str, values: &[(String, JsonValue)], now_sec: u64) -> bool {
        let mut map = self.sessions.lock().unwrap();
        let Some(rec) = map.get_mut(sid) else {
            return false;
        };
        if rec.expires_at_sec <= now_sec {
            map.remove(sid);
            return false;
        }
        let mut candidate = rec.data.clone();
        for (k, v) in values {
            if k == "username" {
                continue;
            }
            if !candidate.contains_key(k) && candidate.len() >= 32 {
                return false;
            }
            candidate.insert(k.clone(), v.clone());
        }
        let serialized_len = JsonValue::Object(
            candidate
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
        .to_json_string()
        .len();
        if serialized_len > MAX_UBUS_SESSION_DATA_BYTES {
            return false;
        }
        rec.data = candidate;
        true
    }
}

/// Dedicated inbound LAN allowlist for IPv4 peers:
/// RFC1918 (`10/8`, `172.16/12`, `192.168/16`), loopback (`127/8`), and link-local (`169.254/16`).
/// Explicitly EXCLUDES ISP CGNAT (`100.64.0.0/10`) and IETF protocol assignments (`192.0.0.0/24`).
fn is_allowed_lan_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 127
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
}

/// Check if an optional peer IP string belongs to a trusted inbound LAN / loopback / link-local / ULA network.
/// Direct local UDS peers without a forwarded IP (`None`) are permitted.
pub fn is_allowed_ubus_peer_ip(peer_ip: Option<&str>) -> bool {
    let Some(raw) = peer_ip else {
        return true;
    };
    let mut s = raw.trim();
    if s.is_empty() {
        return false;
    }
    if let Some(after_open) = s.strip_prefix('[') {
        if let Some((inner, _)) = after_open.split_once(']') {
            s = inner;
        }
    } else if s.matches(':').count() == 1 {
        if let Some((host, _port)) = s.rsplit_once(':') {
            s = host;
        }
    }
    if let Some((addr_no_zone, _)) = s.split_once('%') {
        s = addr_no_zone;
    }
    let Ok(ip) = s.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => is_allowed_lan_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_lan_v4(mapped);
            }
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 or link-local fe80::/10
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 response builders
// ---------------------------------------------------------------------------

fn rpc_error_value(id: JsonValue, code: i64, message: &str) -> JsonValue {
    JsonValue::Object(vec![
        ("jsonrpc".into(), JsonValue::Str("2.0".into())),
        ("id".into(), id),
        (
            "error".into(),
            JsonValue::Object(vec![
                ("code".into(), JsonValue::Int(code)),
                ("message".into(), JsonValue::Str(message.into())),
            ]),
        ),
    ])
}

fn rpc_result_value(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::Object(vec![
        ("jsonrpc".into(), JsonValue::Str("2.0".into())),
        ("id".into(), id),
        ("result".into(), result),
    ])
}

fn ubus_ok(data: JsonValue) -> JsonValue {
    JsonValue::Array(vec![JsonValue::Uint(UBUS_STATUS_OK), data])
}

fn ubus_status_only(rc: u64) -> JsonValue {
    JsonValue::Array(vec![JsonValue::Uint(rc)])
}

fn json_http_200(val: &JsonValue) -> HttpResponse {
    HttpResponse::json(200, val.to_json_string())
        .with_header("Cache-Control", "no-store, no-cache")
}

// ---------------------------------------------------------------------------
// Main HTTP entrypoint for `POST /ubus` (and `OPTIONS /ubus`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn handle_ubus_http_request(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    auth: &AuthEngine,
    sessions: &UbusSessionStore,
    client_peer_ip: Option<&str>,
    trusted_forwarded_host: Option<&str>,
    trusted_proxy_peer: bool,
) -> HttpResponse {
    let mode = read_ubus_rpc_mode(sysroot);
    if mode == UbusRpcMode::Off {
        return HttpResponse::json(404, r#"{"error":"ubus rpc disabled"}"#.to_string());
    }

    // Strict LAN-only peer gate BEFORE `OPTIONS` preflight, method check, or body parsing.
    if !is_allowed_ubus_peer_ip(client_peer_ip) {
        if req.method == "POST" {
            return json_http_200(&rpc_error_value(
                JsonValue::Null,
                RPC_ERR_ACCESS_DENIED,
                "Access denied",
            ));
        }
        return HttpResponse::json(403, r#"{"error":"access denied"}"#.to_string());
    }

    // Anti-CSRF check: reject `Sec-Fetch-Site: cross-site` even if Origin/Referer are absent,
    // and validate Origin/Referer whenever either header is present. Native mobile apps &
    // Home Assistant omit all three headers and pass cleanly.
    let origin = req.header("origin");
    let referer = req.header("referer");
    let sec_fetch_site = req.header("sec-fetch-site");
    let is_cross_site_fetch = sec_fetch_site
        .map(|v| v.trim().eq_ignore_ascii_case("cross-site"))
        .unwrap_or(false);
    let origin_ok = if is_cross_site_fetch {
        false
    } else if origin.is_some() || referer.is_some() {
        validate_same_origin_with_proxy(
            req.effective_host(),
            trusted_forwarded_host,
            req.is_forwarded_https(),
            origin,
            referer,
            sec_fetch_site,
            trusted_proxy_peer,
            false,
        )
        .is_ok()
    } else {
        true
    };

    if req.method == "OPTIONS" {
        if !origin_ok {
            return HttpResponse::json(403, r#"{"error":"cross-origin forbidden"}"#.to_string());
        }
        return HttpResponse::binary_with_type(204, "text/plain; charset=utf-8", Vec::new())
            .with_header("Allow", "POST, OPTIONS");
    }

    if req.method != "POST" {
        return HttpResponse::json(405, r#"{"error":"method not allowed"}"#.to_string())
            .with_header("Allow", "POST, OPTIONS");
    }

    if req.body.len() > MAX_UBUS_BODY_BYTES {
        return HttpResponse::json(413, r#"{"error":"payload too large"}"#.to_string());
    }

    if !origin_ok {
        return json_http_200(&rpc_error_value(
            JsonValue::Null,
            RPC_ERR_ACCESS_DENIED,
            "Access denied",
        ));
    }

    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return json_http_200(&rpc_error_value(
            JsonValue::Null,
            RPC_ERR_PARSE,
            "Parse error",
        ));
    };

    let parsed = match parse_json_value_bounded(body_str, MAX_RPC_JSON_DEPTH) {
        Ok(v) => v,
        Err(_) => {
            return json_http_200(&rpc_error_value(
                JsonValue::Null,
                RPC_ERR_PARSE,
                "Parse error",
            ));
        }
    };

    let now_sec = realtime_sec();
    let peer_label = client_peer_ip.unwrap_or("local");

    match parsed {
        JsonValue::Object(_) => {
            let resp = dispatch_single_rpc(
                &parsed, mode, sysroot, auth, sessions, peer_label, now_sec,
            );
            json_http_200(&resp)
        }
        JsonValue::Array(items) => {
            if items.is_empty() || items.len() > MAX_UBUS_BATCH_ITEMS {
                return json_http_200(&rpc_error_value(
                    JsonValue::Null,
                    RPC_ERR_INVALID_REQUEST,
                    "Invalid request",
                ));
            }
            let responses: Vec<JsonValue> = items
                .iter()
                .map(|item| {
                    dispatch_single_rpc(item, mode, sysroot, auth, sessions, peer_label, now_sec)
                })
                .collect();
            json_http_200(&JsonValue::Array(responses))
        }
        _ => json_http_200(&rpc_error_value(
            JsonValue::Null,
            RPC_ERR_INVALID_REQUEST,
            "Invalid request",
        )),
    }
}

fn dispatch_single_rpc(
    req: &JsonValue,
    mode: UbusRpcMode,
    sysroot: Option<&Path>,
    auth: &AuthEngine,
    sessions: &UbusSessionStore,
    peer_ip: &str,
    now_sec: u64,
) -> JsonValue {
    let id = req.get("id").cloned().unwrap_or(JsonValue::Null);
    if !matches!(
        id,
        JsonValue::Null | JsonValue::Int(_) | JsonValue::Uint(_) | JsonValue::Str(_)
    ) {
        return rpc_error_value(JsonValue::Null, RPC_ERR_INVALID_REQUEST, "Invalid request");
    }

    if req.get_str("jsonrpc") != Some("2.0") {
        return rpc_error_value(id, RPC_ERR_INVALID_REQUEST, "Invalid request");
    }

    let Some(rpc_method) = req.get_str("method") else {
        return rpc_error_value(id, RPC_ERR_INVALID_REQUEST, "Invalid request");
    };

    match rpc_method {
        "call" => {
            let Some(params) = req.get_array("params") else {
                return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
            };
            handle_rpc_call(id, params, mode, sysroot, auth, sessions, peer_ip, now_sec)
        }
        "list" => {
            let params_opt = match req.get("params") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::Array(arr)) => Some(arr.as_slice()),
                Some(_) => {
                    return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
                }
            };
            handle_rpc_list(id, params_opt, mode, sysroot, sessions, now_sec)
        }
        _ => rpc_error_value(id, RPC_ERR_METHOD_NOT_FOUND, "Method not found"),
    }
}

// ---------------------------------------------------------------------------
// `method: "list"`
// ---------------------------------------------------------------------------

fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn empty_sig(methods: &[&str]) -> JsonValue {
    JsonValue::Object(
        methods
            .iter()
            .map(|m| ((*m).to_string(), JsonValue::Object(Vec::new())))
            .collect(),
    )
}

fn build_available_objects(
    mode: UbusRpcMode,
    sysroot: Option<&Path>,
) -> BTreeMap<String, JsonValue> {
    let mut map = BTreeMap::new();
    map.insert(
        "session".to_string(),
        empty_sig(&["login", "access", "get", "set", "list", "destroy"]),
    );
    map.insert(
        "luci-rpc".to_string(),
        empty_sig(&[
            "getHostHints",
            "getDHCPLeases",
            "getNetworkDevices",
            "getBoardJSON",
            "getWirelessDevices",
        ]),
    );
    map.insert(
        "iwinfo".to_string(),
        empty_sig(&[
            "devices",
            "info",
            "assoclist",
            "freqlist",
            "txpowerlist",
            "countrylist",
            "phyname",
        ]),
    );
    let uci_methods: &[&str] = match mode {
        UbusRpcMode::Full => &["configs", "get", "set", "add", "delete", "commit", "revert"],
        _ => &["configs", "get"],
    };
    map.insert("uci".to_string(), empty_sig(uci_methods));
    map.insert("file".to_string(), empty_sig(&["stat", "read"]));

    // Core whitelisted OpenWrt ubus objects
    let sys_methods: &[&str] = match mode {
        UbusRpcMode::Full => &["board", "info", "reboot"],
        _ => &["board", "info"],
    };
    map.insert("system".to_string(), empty_sig(sys_methods));
    let net_if_methods: &[&str] = match mode {
        UbusRpcMode::Full => &["dump", "status", "up", "down"],
        _ => &["dump", "status"],
    };
    map.insert("network.interface".to_string(), empty_sig(net_if_methods));
    map.insert("network.device".to_string(), empty_sig(&["status"]));
    map.insert("network.wireless".to_string(), empty_sig(&["status"]));
    map.insert("service".to_string(), empty_sig(&["list"]));
    map.insert("dhcp".to_string(), empty_sig(&["ipv4leases", "ipv6leases"]));

    // Dynamically discover live hostapd.* and network.interface.* objects on OpenWrt
    if is_live_openwrt_sysroot(sysroot) {
        if let Ok((0, out, _)) = run_cmd_capture_timeout("ubus", &["list"], 1500) {
            for line in out.lines() {
                let obj = line.trim();
                if let Some(suffix) = obj.strip_prefix("hostapd.") {
                    if is_valid_ubus_suffix(suffix) {
                        let methods: &[&str] = match mode {
                            UbusRpcMode::Full => &["get_clients", "get_status", "del_client"],
                            _ => &["get_clients", "get_status"],
                        };
                        map.insert(obj.to_string(), empty_sig(methods));
                    }
                } else if let Some(suffix) = obj.strip_prefix("network.interface.") {
                    if is_valid_ubus_suffix(suffix) {
                        let methods: &[&str] = match mode {
                            UbusRpcMode::Full => &["status", "up", "down"],
                            _ => &["status"],
                        };
                        map.insert(obj.to_string(), empty_sig(methods));
                    }
                }
            }
        }
    }

    map
}

fn is_32_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn handle_rpc_list(
    id: JsonValue,
    params_opt: Option<&[JsonValue]>,
    mode: UbusRpcMode,
    sysroot: Option<&Path>,
    sessions: &UbusSessionStore,
    now_sec: u64,
) -> JsonValue {
    let all = build_available_objects(mode, sysroot);

    // Shape (a): omitted or `null` `params` -> standard `uhttpd-mod-ubus` array of object names.
    let Some(params) = params_opt else {
        let names = all.into_keys().map(JsonValue::Str).collect();
        return rpc_result_value(id, JsonValue::Array(names));
    };

    // Per GHSA-8m22-f4hp-hpp4: every element MUST be a bounded string (reject ints/nulls/objects).
    let mut strs = Vec::with_capacity(params.len());
    for item in params {
        let Some(s) = item.as_str() else {
            return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
        };
        if s.len() > MAX_UBUS_LIST_PATTERN_BYTES {
            return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
        }
        strs.push(s);
    }

    // Shape (b): `params[0]` is a 32-hex session ID -> validate/touch session, filter by `params[1..]`.
    // Shape (c): standard `uhttpd-mod-ubus` glob string array (`[]`, `["hostapd.*"]`, `["*"]`).
    let globs: &[&str] = if let Some(&first) = strs.first() {
        if is_32_hex(first) {
            if sessions.validate_and_touch(first, now_sec).is_none() {
                return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
            }
            &strs[1..]
        } else {
            &strs[..]
        }
    } else {
        &[]
    };

    if globs.len() > MAX_UBUS_LIST_PATTERNS {
        return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
    }

    let mut out = Vec::new();
    for (name, sig) in all {
        if globs.is_empty() || globs.iter().any(|g| glob_match(g, &name)) {
            out.push((name, sig));
        }
    }
    rpc_result_value(id, JsonValue::Object(out))
}

// ---------------------------------------------------------------------------
// `method: "call"`
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn handle_rpc_call(
    id: JsonValue,
    params: &[JsonValue],
    mode: UbusRpcMode,
    sysroot: Option<&Path>,
    auth: &AuthEngine,
    sessions: &UbusSessionStore,
    peer_ip: &str,
    now_sec: u64,
) -> JsonValue {
    if params.len() < 3 || params.len() > 4 {
        return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
    }
    let Some(sid) = params[0].as_str() else {
        return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
    };
    let Some(object) = params[1].as_str() else {
        return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
    };
    let Some(method) = params[2].as_str() else {
        return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters");
    };
    let empty_obj = JsonValue::Object(Vec::new());
    let args = match params.get(3) {
        Some(v @ JsonValue::Object(_)) => v,
        None => &empty_obj,
        Some(_) => return rpc_error_value(id, RPC_ERR_INVALID_PARAMS, "Invalid parameters"),
    };

    // Zero SID may ONLY invoke `session.login`.
    if sid == ZERO_UBUS_SID {
        if object == "session" && method == "login" {
            return handle_session_login(id, args, mode, auth, sessions, peer_ip, now_sec);
        }
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }

    // Authenticated session required for everything else (including non-zero session.login).
    if object == "session" && method == "login" {
        return handle_session_login(id, args, mode, auth, sessions, peer_ip, now_sec);
    }

    let Some(session) = sessions.validate_and_touch(sid, now_sec) else {
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    };

    match object {
        "session" => handle_session_call(id, method, args, &session, mode, sessions, now_sec),
        "luci-rpc" => rpc_result_value(id, handle_luci_rpc_call(method, args, sysroot)),
        "iwinfo" => rpc_result_value(id, handle_iwinfo_call(method, args, sysroot)),
        "uci" => handle_uci_call(id, method, args, mode, sysroot),
        "file" => handle_file_call(id, method, args, sysroot),
        _ => handle_ubusd_bridge_call(id, object, method, args, mode, sysroot),
    }
}

// ---------------------------------------------------------------------------
// Virtual object: `session`
// ---------------------------------------------------------------------------

fn str_array(items: &[&str]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| JsonValue::Str((*s).into())).collect())
}

fn build_session_acls(mode: UbusRpcMode) -> JsonValue {
    let full = mode == UbusRpcMode::Full;
    let ubus_acl = vec![
        ("session".into(), str_array(&["*"])),
        ("luci-rpc".into(), str_array(&["*"])),
        ("iwinfo".into(), str_array(&["*"])),
        (
            "uci".into(),
            str_array(if full {
                &["configs", "get", "set", "add", "delete", "commit", "revert"]
            } else {
                &["configs", "get"]
            }),
        ),
        ("file".into(), str_array(&["stat", "read"])),
        (
            "system".into(),
            str_array(if full {
                &["board", "info", "reboot"]
            } else {
                &["board", "info"]
            }),
        ),
        (
            "network.interface".into(),
            str_array(if full {
                &["dump", "status", "up", "down"]
            } else {
                &["dump", "status"]
            }),
        ),
        (
            "network.interface.*".into(),
            str_array(if full {
                &["status", "up", "down"]
            } else {
                &["status"]
            }),
        ),
        ("network.device".into(), str_array(&["status"])),
        ("network.wireless".into(), str_array(&["status"])),
        (
            "hostapd.*".into(),
            str_array(if full {
                &["get_clients", "get_status", "del_client"]
            } else {
                &["get_clients", "get_status"]
            }),
        ),
        ("service".into(), str_array(&["list"])),
        ("dhcp".into(), str_array(&["ipv4leases", "ipv6leases"])),
    ];
    let mut access_group = vec![("read".into(), str_array(&["*"]))];
    if full {
        access_group.push(("write".into(), str_array(&["*"])));
    }
    JsonValue::Object(vec![
        ("access-group".into(), JsonValue::Object(access_group)),
        ("ubus".into(), JsonValue::Object(ubus_acl)),
        (
            "uci".into(),
            JsonValue::Object(vec![(
                "*".into(),
                str_array(if full { &["read", "write"] } else { &["read"] }),
            )]),
        ),
    ])
}

fn session_to_json(session: &UbusSession, mode: UbusRpcMode, now_sec: u64) -> JsonValue {
    let remaining = session.expires_at_sec.saturating_sub(now_sec);
    let data_pairs: Vec<(String, JsonValue)> = session
        .data
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    JsonValue::Object(vec![
        ("ubus_rpc_session".into(), JsonValue::Str(session.sid.clone())),
        ("timeout".into(), JsonValue::Uint(session.timeout)),
        ("expires".into(), JsonValue::Uint(remaining)),
        ("acls".into(), build_session_acls(mode)),
        ("data".into(), JsonValue::Object(data_pairs)),
    ])
}

fn handle_session_login(
    id: JsonValue,
    args: &JsonValue,
    mode: UbusRpcMode,
    auth: &AuthEngine,
    sessions: &UbusSessionStore,
    peer_ip: &str,
    now_sec: u64,
) -> JsonValue {
    let Some(username) = args.get_str("username") else {
        return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
    };
    let password = args.get_str("password").unwrap_or("");
    let timeout = args.get_u64("timeout");

    // Rate-limit brute-force attempts via shared AuthEngine
    if auth.check_login_rate_limit(peer_ip, now_sec).is_err() {
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }

    // Hard security gate: NEVER permit empty root password login over `/ubus`.
    if auth.is_password_empty() || password.is_empty() {
        auth.record_login_failure(peer_ip, now_sec);
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }

    if !auth.verify_credentials(username, password) {
        auth.record_login_failure(peer_ip, now_sec);
        return rpc_result_value(id, ubus_status_only(UBUS_STATUS_PERMISSION_DENIED));
    }

    auth.clear_login_failures(peer_ip);
    let rec = sessions.issue(username, timeout, now_sec);
    rpc_result_value(id, ubus_ok(session_to_json(&rec, mode, now_sec)))
}

fn handle_session_call(
    id: JsonValue,
    method: &str,
    args: &JsonValue,
    session: &UbusSession,
    mode: UbusRpcMode,
    sessions: &UbusSessionStore,
    now_sec: u64,
) -> JsonValue {
    match method {
        "list" => rpc_result_value(id, ubus_ok(session_to_json(session, mode, now_sec))),
        "destroy" => {
            sessions.destroy(&session.sid);
            rpc_result_value(id, ubus_ok(JsonValue::Object(Vec::new())))
        }
        "access" => {
            let scope = args.get_str("scope").unwrap_or("");
            let object = args.get_str("object").unwrap_or("");
            let function = args.get_str("function").unwrap_or("read");
            let allowed = match scope {
                "ubus" => is_object_method_allowed(object, function, mode),
                "uci" => {
                    if function == "write" {
                        mode == UbusRpcMode::Full && !is_blocked_uci_write_package(object)
                    } else {
                        !is_blocked_uci_read_package(object)
                    }
                }
                "file" => function == "read" && FILE_READ_ALLOWLIST.contains(&object),
                _ => function == "read" || mode == UbusRpcMode::Full,
            };
            rpc_result_value(
                id,
                ubus_ok(JsonValue::Object(vec![(
                    "access".into(),
                    JsonValue::Bool(allowed),
                )])),
            )
        }
        "get" => {
            let keys = args.get_array("keys");
            let mut vals = Vec::new();
            match keys {
                Some(arr) => {
                    for k in arr.iter().filter_map(JsonValue::as_str) {
                        if let Some(v) = session.data.get(k) {
                            vals.push((k.to_string(), v.clone()));
                        }
                    }
                }
                None => {
                    for (k, v) in &session.data {
                        vals.push((k.clone(), v.clone()));
                    }
                }
            }
            rpc_result_value(
                id,
                ubus_ok(JsonValue::Object(vec![(
                    "values".into(),
                    JsonValue::Object(vals),
                )])),
            )
        }
        "set" => {
            if let Some(pairs) = args.get_obj("values") {
                if !sessions.set_values(&session.sid, pairs, now_sec) {
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
                }
            }
            rpc_result_value(id, ubus_ok(JsonValue::Object(Vec::new())))
        }
        _ => rpc_result_value(id, ubus_status_only(UBUS_STATUS_METHOD_NOT_FOUND)),
    }
}

// ---------------------------------------------------------------------------
// Virtual object: `luci-rpc`
// ---------------------------------------------------------------------------

fn handle_luci_rpc_call(method: &str, _args: &JsonValue, sysroot: Option<&Path>) -> JsonValue {
    match method {
        "getHostHints" => ubus_ok(build_host_hints(sysroot)),
        "getDHCPLeases" => ubus_ok(build_dhcp_leases(sysroot)),
        "getNetworkDevices" => ubus_ok(build_network_devices(sysroot)),
        "getBoardJSON" => ubus_ok(build_board_json(sysroot)),
        "getWirelessDevices" => ubus_ok(build_wireless_devices(sysroot)),
        _ => ubus_status_only(UBUS_STATUS_METHOD_NOT_FOUND),
    }
}

#[derive(Default)]
struct HostHintEntry {
    name: Option<String>,
    ip4: Vec<String>,
    ip6: Vec<String>,
}

fn push_unique_str(vec: &mut Vec<String>, s: String) {
    if !s.is_empty() && !vec.iter().any(|x| x == &s) {
        vec.push(s);
    }
}

fn build_host_hints(sysroot: Option<&Path>) -> JsonValue {
    let mut by_mac: BTreeMap<String, HostHintEntry> = BTreeMap::new();

    // 1. /tmp/dhcp.leases: `<expires> <mac> <ip> <hostname> <clientid>`
    if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/dhcp.leases")) {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let mac = parts[1].to_ascii_uppercase();
            let ip = parts[2].to_string();
            let host = parts[3];
            let entry = by_mac.entry(mac).or_default();
            if host != "*" && !host.is_empty() && entry.name.is_none() {
                entry.name = Some(host.to_string());
            }
            if ip.contains(':') {
                push_unique_str(&mut entry.ip6, ip);
            } else {
                push_unique_str(&mut entry.ip4, ip);
            }
        }
    }

    // 2. /proc/net/arp: `<ip> <hwtype> <flags> <mac> <mask> <dev>`
    if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/net/arp")) {
        for line in raw.lines().skip(1) {
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let ip = parts[0];
            let mac = parts[3].to_ascii_uppercase();
            if mac == "00:00:00:00:00:00" || mac.len() != 17 {
                continue;
            }
            let entry = by_mac.entry(mac).or_default();
            push_unique_str(&mut entry.ip4, ip.to_string());
        }
    }

    let mut pairs = Vec::with_capacity(by_mac.len());
    for (mac, e) in by_mac {
        let mut obj = Vec::new();
        if let Some(name) = e.name {
            obj.push(("name".into(), JsonValue::Str(name)));
        }
        obj.push((
            "ipaddrs".into(),
            JsonValue::Array(e.ip4.into_iter().map(JsonValue::Str).collect()),
        ));
        obj.push((
            "ip6addrs".into(),
            JsonValue::Array(e.ip6.into_iter().map(JsonValue::Str).collect()),
        ));
        pairs.push((mac, JsonValue::Object(obj)));
    }
    JsonValue::Object(pairs)
}

fn build_dhcp_leases(sysroot: Option<&Path>) -> JsonValue {
    let now_sec = realtime_sec();
    let mut leases4 = Vec::new();
    if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/dhcp.leases")) {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let exp_ts = parts[0].parse::<u64>().unwrap_or(0);
            let expires = if exp_ts == 0 {
                0i64
            } else {
                exp_ts.saturating_sub(now_sec) as i64
            };
            let mac = parts[1].to_ascii_uppercase();
            let ip = parts[2];
            let hostname = if parts[3] == "*" { "" } else { parts[3] };
            let mut obj = vec![
                ("expires".into(), JsonValue::Int(expires)),
                ("macaddr".into(), JsonValue::Str(mac)),
                ("ipaddr".into(), JsonValue::Str(ip.into())),
            ];
            if !hostname.is_empty() {
                obj.push(("hostname".into(), JsonValue::Str(hostname.into())));
            }
            leases4.push(JsonValue::Object(obj));
        }
    }
    JsonValue::Object(vec![
        ("dhcp_leases".into(), JsonValue::Array(leases4)),
        ("dhcp6_leases".into(), JsonValue::Array(Vec::new())),
    ])
}

fn read_sys_u64(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn build_network_devices(sysroot: Option<&Path>) -> JsonValue {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let live_addrs = if sysroot.is_none() {
        fetch_live_iface_addrs(sysroot)
    } else {
        BTreeMap::new()
    };

    let mut names: Vec<String> = fs::read_dir(&net_dir)
        .ok()
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    names.sort();

    let mut pairs = Vec::new();
    for ifname in names {
        let dir = net_dir.join(&ifname);
        let operstate = fs::read_to_string(dir.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let carrier = read_sys_u64(&dir.join("carrier"));
        let up = operstate == "up" || carrier == 1;
        let mac = fs::read_to_string(dir.join("address"))
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        let mtu = read_sys_u64(&dir.join("mtu"));
        let speed = fs::read_to_string(dir.join("speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(0);
        let stats_dir = dir.join("statistics");
        let stats = JsonValue::Object(vec![
            ("rx_bytes".into(), JsonValue::Uint(read_sys_u64(&stats_dir.join("rx_bytes")))),
            ("tx_bytes".into(), JsonValue::Uint(read_sys_u64(&stats_dir.join("tx_bytes")))),
            ("rx_packets".into(), JsonValue::Uint(read_sys_u64(&stats_dir.join("rx_packets")))),
            ("tx_packets".into(), JsonValue::Uint(read_sys_u64(&stats_dir.join("tx_packets")))),
        ]);
        let dev_type = if dir.join("bridge").exists() {
            "bridge"
        } else if dir.join("wireless").exists() || dir.join("phy80211").exists() {
            "wifi"
        } else if ifname.contains('.') {
            "vlan"
        } else {
            "ethernet"
        };

        let mut ip4 = Vec::new();
        let mut ip6 = Vec::new();
        if let Some(la) = live_addrs.get(&ifname) {
            if !la.ipv4.is_empty() {
                ip4.push(JsonValue::Object(vec![(
                    "address".into(),
                    JsonValue::Str(la.ipv4.clone()),
                )]));
            }
            if !la.ipv6.is_empty() {
                ip6.push(JsonValue::Object(vec![(
                    "address".into(),
                    JsonValue::Str(la.ipv6.clone()),
                )]));
            }
        }

        let dev_obj = JsonValue::Object(vec![
            ("name".into(), JsonValue::Str(ifname.clone())),
            ("type".into(), JsonValue::Str(dev_type.into())),
            ("up".into(), JsonValue::Bool(up)),
            ("mac".into(), JsonValue::Str(mac)),
            ("mtu".into(), JsonValue::Uint(mtu)),
            ("speed".into(), JsonValue::Int(speed)),
            ("stats".into(), stats),
            ("ipaddrs".into(), JsonValue::Array(ip4)),
            ("ip6addrs".into(), JsonValue::Array(ip6)),
        ]);
        pairs.push((ifname, dev_obj));
    }
    JsonValue::Object(pairs)
}

fn build_board_json(sysroot: Option<&Path>) -> JsonValue {
    let bj_path = resolve_in_sysroot(sysroot, "/etc/board.json");
    if let Ok(raw) = fs::read_to_string(&bj_path) {
        if let Ok(val) = JsonValue::parse(&raw) {
            if matches!(val, JsonValue::Object(_)) {
                return val;
            }
        }
    }
    let caps = BoardCapabilities::detect(sysroot);
    JsonValue::Object(vec![(
        "model".into(),
        JsonValue::Object(vec![
            ("id".into(), JsonValue::Str(caps.compatible)),
            ("name".into(), JsonValue::Str(caps.model)),
        ]),
    )])
}

fn build_wireless_devices(sysroot: Option<&Path>) -> JsonValue {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let Ok(pkg) = UciPackage::load_or_empty(root, "wireless") else {
        return JsonValue::Object(Vec::new());
    };

    let mut out = Vec::new();
    for (idx, radio) in pkg.sections_of_type("wifi-device").iter().enumerate() {
        let rname = radio
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("radio{idx}"));
        let disabled = matches!(radio.get("disabled"), Some("1" | "true"));
        let mut cfg_pairs = Vec::new();
        for key in ["band", "channel", "htmode", "country", "txpower"] {
            if let Some(v) = radio.get(key) {
                cfg_pairs.push((key.to_string(), JsonValue::Str(v.to_string())));
            }
        }
        let mut ifaces = Vec::new();
        for iface in pkg.sections_of_type("wifi-iface") {
            let matches_radio = iface.get("device") == Some(rname.as_str())
                || iface.get_list("device").iter().any(|d| d == &rname);
            if !matches_radio {
                continue;
            }
            let sec_name = iface.name().unwrap_or("iface").to_string();
            let mut icfg = Vec::new();
            for key in ["mode", "ssid", "encryption", "network", "mlo"] {
                if let Some(v) = iface.get(key) {
                    icfg.push((key.to_string(), JsonValue::Str(v.to_string())));
                }
            }
            let ifname = iface
                .get("ifname")
                .map(str::to_string)
                .unwrap_or_else(|| sec_name.clone());
            ifaces.push(JsonValue::Object(vec![
                ("section".into(), JsonValue::Str(sec_name)),
                ("ifname".into(), JsonValue::Str(ifname)),
                ("config".into(), JsonValue::Object(icfg)),
            ]));
        }
        out.push((
            rname,
            JsonValue::Object(vec![
                ("up".into(), JsonValue::Bool(!disabled)),
                ("disabled".into(), JsonValue::Bool(disabled)),
                ("config".into(), JsonValue::Object(cfg_pairs)),
                ("interfaces".into(), JsonValue::Array(ifaces)),
            ]),
        ));
    }
    JsonValue::Object(out)
}

// ---------------------------------------------------------------------------
// Virtual object: `iwinfo`
// ---------------------------------------------------------------------------

fn is_valid_netdev_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn iwinfo_ifname_matches(client_ifname: &str, dev: &str) -> bool {
    client_ifname == dev
        || client_ifname
            .strip_prefix(dev)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn discover_wifi_devices(sysroot: Option<&Path>) -> Vec<String> {
    let mut devs = Vec::new();
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    if let Ok(rd) = fs::read_dir(&net_dir) {
        for ent in rd.flatten() {
            let Ok(name) = ent.file_name().into_string() else {
                continue;
            };
            let p = ent.path();
            if p.join("phy80211").exists() || p.join("wireless").exists() {
                push_unique_str(&mut devs, name);
            }
        }
    }
    if devs.is_empty() {
        let root = sysroot.unwrap_or_else(|| Path::new("/"));
        if let Ok(pkg) = UciPackage::load_or_empty(root, "wireless") {
            for sec in pkg.sections_of_type("wifi-iface") {
                if let Some(ifn) = sec.get("ifname") {
                    if is_valid_netdev_name(ifn) {
                        push_unique_str(&mut devs, ifn.to_string());
                    }
                }
            }
        }
    }
    devs.sort();
    devs
}

fn handle_iwinfo_call(method: &str, args: &JsonValue, sysroot: Option<&Path>) -> JsonValue {
    match method {
        "devices" => {
            let devs = discover_wifi_devices(sysroot);
            ubus_ok(JsonValue::Object(vec![(
                "devices".into(),
                JsonValue::Array(devs.into_iter().map(JsonValue::Str).collect()),
            )]))
        }
        "info" => {
            let Some(dev) = args.get_str("device") else {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            };
            if !is_valid_netdev_name(dev) {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            }
            if is_live_openwrt_sysroot(sysroot) {
                if let Ok((0, out, _)) = run_cmd_capture_timeout("iwinfo", &[dev, "info"], 1500) {
                    return ubus_ok(parse_iwinfo_info_text(dev, &out));
                }
            }
            ubus_ok(build_iwinfo_fallback_info(dev, sysroot))
        }
        "assoclist" => {
            let Some(dev) = args.get_str("device") else {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            };
            if !is_valid_netdev_name(dev) {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            }
            let mut results = Vec::new();
            if sysroot.is_none() {
                let map = fetch_wifi_clients_map(sysroot);
                for (mac, info) in map.iter() {
                    if iwinfo_ifname_matches(&info.ifname, dev) {
                        results.push(JsonValue::Object(vec![
                            ("mac".into(), JsonValue::Str(mac.to_ascii_uppercase())),
                            ("signal".into(), JsonValue::Int(info.signal_dbm.unwrap_or(0) as i64)),
                            ("noise".into(), JsonValue::Int(info.noise_dbm.unwrap_or(-95) as i64)),
                            ("inactive".into(), JsonValue::Uint(0)),
                            (
                                "rx".into(),
                                JsonValue::Object(vec![
                                    (
                                        "rate".into(),
                                        JsonValue::Uint(
                                            (info.rx_rate_mbps.unwrap_or(0.0) * 1000.0) as u64,
                                        ),
                                    ),
                                    ("packets".into(), JsonValue::Uint(0)),
                                ]),
                            ),
                            (
                                "tx".into(),
                                JsonValue::Object(vec![
                                    (
                                        "rate".into(),
                                        JsonValue::Uint(
                                            (info.tx_rate_mbps.unwrap_or(0.0) * 1000.0) as u64,
                                        ),
                                    ),
                                    ("packets".into(), JsonValue::Uint(0)),
                                ]),
                            ),
                        ]));
                    }
                }
            }
            ubus_ok(JsonValue::Object(vec![(
                "results".into(),
                JsonValue::Array(results),
            )]))
        }
        "phyname" => {
            let Some(sec) = args.get_str("section") else {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            };
            if !is_valid_uci_ident(sec) {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            }
            let phy = if sec == "radio1" { "phy0" } else { "phy0" };
            ubus_ok(JsonValue::Object(vec![(
                "phyname".into(),
                JsonValue::Str(phy.into()),
            )]))
        }
        "freqlist" | "txpowerlist" | "countrylist" => {
            let Some(dev) = args.get_str("device") else {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            };
            if !is_valid_netdev_name(dev) {
                return ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT);
            }
            ubus_ok(JsonValue::Object(vec![(
                "results".into(),
                JsonValue::Array(Vec::new()),
            )]))
        }
        _ => ubus_status_only(UBUS_STATUS_METHOD_NOT_FOUND),
    }
}

fn parse_iwinfo_info_text(dev: &str, text: &str) -> JsonValue {
    let mut ssid = String::new();
    let mut bssid = String::new();
    let mut mode = "Master".to_string();
    let mut channel = 0u64;
    let mut signal = 0i64;
    let mut noise = -95i64;
    let mut txpower = 0i64;

    for line in text.lines() {
        let t = line.trim();
        if let Some(idx) = t.find("ESSID: \"") {
            let rest = &t[idx + 8..];
            if let Some(end) = rest.find('"') {
                ssid = rest[..end].to_string();
            }
        }
        if let Some(idx) = t.find("Access Point: ") {
            bssid = t[idx + 14..].split_ascii_whitespace().next().unwrap_or("").to_string();
        }
        if let Some(idx) = t.find("Mode: ") {
            mode = t[idx + 6..].split_ascii_whitespace().next().unwrap_or("Master").to_string();
        }
        if let Some(idx) = t.find("Channel: ") {
            if let Some(tok) = t[idx + 9..].split_ascii_whitespace().next() {
                channel = tok.parse::<u64>().unwrap_or(0);
            }
        }
        if let Some(idx) = t.find("Tx-Power: ") {
            if let Some(tok) = t[idx + 10..].split_ascii_whitespace().next() {
                txpower = tok.parse::<i64>().unwrap_or(0);
            }
        }
        if let Some(idx) = t.find("Signal: ") {
            if let Some(tok) = t[idx + 8..].split_ascii_whitespace().next() {
                signal = tok.parse::<i64>().unwrap_or(0);
            }
        }
        if let Some(idx) = t.find("Noise: ") {
            if let Some(tok) = t[idx + 7..].split_ascii_whitespace().next() {
                noise = tok.parse::<i64>().unwrap_or(-95);
            }
        }
    }

    JsonValue::Object(vec![
        ("device".into(), JsonValue::Str(dev.into())),
        ("ssid".into(), JsonValue::Str(ssid)),
        ("bssid".into(), JsonValue::Str(bssid)),
        ("mode".into(), JsonValue::Str(mode)),
        ("channel".into(), JsonValue::Uint(channel)),
        ("txpower".into(), JsonValue::Int(txpower)),
        ("signal".into(), JsonValue::Int(signal)),
        ("noise".into(), JsonValue::Int(noise)),
    ])
}

fn build_iwinfo_fallback_info(dev: &str, sysroot: Option<&Path>) -> JsonValue {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let mut ssid = String::new();
    let mut mode = "Master".to_string();
    if let Ok(pkg) = UciPackage::load_or_empty(root, "wireless") {
        if let Some(sec) = pkg
            .sections_of_type("wifi-iface")
            .into_iter()
            .find(|s| s.get("ifname") == Some(dev) || s.name() == Some(dev))
        {
            ssid = sec.get("ssid").unwrap_or("").to_string();
            if sec.get("mode") == Some("sta") {
                mode = "Client".to_string();
            }
        }
    }
    let mac = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        &format!("/sys/class/net/{dev}/address"),
    ))
    .unwrap_or_default()
    .trim()
    .to_ascii_uppercase();
    JsonValue::Object(vec![
        ("device".into(), JsonValue::Str(dev.into())),
        ("ssid".into(), JsonValue::Str(ssid)),
        ("bssid".into(), JsonValue::Str(mac)),
        ("mode".into(), JsonValue::Str(mode)),
        ("channel".into(), JsonValue::Uint(0)),
        ("txpower".into(), JsonValue::Int(0)),
        ("signal".into(), JsonValue::Int(0)),
        ("noise".into(), JsonValue::Int(-95)),
    ])
}

// ---------------------------------------------------------------------------
// Virtual object: `uci`
// ---------------------------------------------------------------------------

fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_uci_section_ref(s: &str) -> bool {
    if is_valid_uci_ident(s) {
        return true;
    }
    // Allow `@type[idx]`
    if let Some(rest) = s.strip_prefix('@') {
        if let Some((stype, idx_part)) = rest.split_once('[') {
            if let Some(idx_str) = idx_part.strip_suffix(']') {
                return is_valid_uci_ident(stype)
                    && !idx_str.is_empty()
                    && idx_str.bytes().all(|b| b.is_ascii_digit());
            }
        }
    }
    false
}

fn is_blocked_uci_read_package(pkg: &str) -> bool {
    let lo = pkg.to_ascii_lowercase();
    UCI_BLOCKED_PACKAGES.iter().any(|b| *b == lo)
}

fn is_blocked_uci_write_package(pkg: &str) -> bool {
    let lo = pkg.to_ascii_lowercase();
    UCI_WRITE_BLOCKED_PACKAGES.iter().any(|b| *b == lo)
}

fn is_secret_uci_option(key: &str) -> bool {
    let lo = key.to_ascii_lowercase();
    matches!(
        lo.as_str(),
        "key"
            | "key1"
            | "key2"
            | "key3"
            | "key4"
            | "password"
            | "passwd"
            | "passphrase"
            | "pwd"
            | "secret"
            | "psk"
            | "token"
            | "r0kh"
            | "r1kh"
            | "privkey"
            | "priv_key"
            | "priv_key_pwd"
            | "authkey"
            | "apikey"
            | "credential"
            | "credentials"
            | "sub_url"
    ) || lo.ends_with("_key")
        || lo.ends_with("_password")
        || lo.ends_with("_passwd")
        || lo.ends_with("_passphrase")
        || lo.ends_with("_pwd")
        || lo.ends_with("_secret")
        || lo.ends_with("_token")
        || lo.ends_with("_psk")
        || lo.ends_with("_credential")
        || lo.ends_with("_credentials")
        || lo.contains("private_key")
        || lo.contains("privkey")
        || lo.contains("priv_key")
        || lo.contains("preshared_key")
        || lo.contains("authkey")
        || lo.contains("apikey")
        || lo.contains("sub_url")
}

/// Resolve a UCI section reference (`"lan"`, `"@system[0]"`, or anonymous `"cfg000001"`)
/// into `(section_index, canonical_spec)` usable with [`UciPackage`].
fn resolve_uci_section_ref(pkg: &UciPackage, sec_ref: &str) -> Option<(usize, String)> {
    if let Some(idx) = pkg.resolve_section(sec_ref) {
        return Some((idx, sec_ref.to_string()));
    }
    let hex = sec_ref.strip_prefix("cfg")?;
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let one_based = usize::from_str_radix(hex, 16).ok()?;
    if one_based == 0 {
        return None;
    }
    let idx = one_based - 1;
    let target = pkg.sections().get(idx)?;
    if target.name().is_some() {
        return None;
    }
    let type_idx = pkg.sections()[..idx]
        .iter()
        .filter(|s| s.stype() == target.stype())
        .count();
    Some((idx, format!("@{}[{type_idx}]", target.stype())))
}

fn uci_parsed_section_to_json(
    sec: &crate::infra::uci::UciSection,
    idx: usize,
    redact_secrets: bool,
) -> (String, JsonValue) {
    let is_anon = sec.name.starts_with('@');
    let sec_key = if is_anon {
        format!("cfg{:06x}", idx + 1)
    } else {
        sec.name.clone()
    };
    let mut pairs = vec![
        (".anonymous".into(), JsonValue::Bool(is_anon)),
        (".type".into(), JsonValue::Str(sec.stype.clone())),
        (".name".into(), JsonValue::Str(sec_key.clone())),
        (".index".into(), JsonValue::Uint(idx as u64)),
    ];
    for (key, value) in &sec.options {
        if redact_secrets && is_secret_uci_option(key) {
            continue;
        }
        pairs.push((key.clone(), JsonValue::Str(value.clone())));
    }
    for (key, vals) in &sec.lists {
        if redact_secrets && is_secret_uci_option(key) {
            continue;
        }
        pairs.push((
            key.clone(),
            JsonValue::Array(vals.iter().cloned().map(JsonValue::Str).collect()),
        ));
    }
    (sec_key, JsonValue::Object(pairs))
}

fn handle_uci_call(
    id: JsonValue,
    method: &str,
    args: &JsonValue,
    mode: UbusRpcMode,
    sysroot: Option<&Path>,
) -> JsonValue {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    match method {
        "configs" => {
            let cfg_dir = resolve_in_sysroot(sysroot, "/etc/config");
            let mut names = Vec::new();
            if let Ok(rd) = fs::read_dir(&cfg_dir) {
                for ent in rd.flatten() {
                    let Ok(name) = ent.file_name().into_string() else {
                        continue;
                    };
                    if !is_valid_uci_ident(&name)
                        || is_blocked_uci_read_package(&name)
                        || !ent.path().is_file()
                    {
                        continue;
                    }
                    names.push(name);
                }
            }
            names.sort();
            rpc_result_value(
                id,
                ubus_ok(JsonValue::Object(vec![(
                    "configs".into(),
                    JsonValue::Array(names.into_iter().map(JsonValue::Str).collect()),
                )])),
            )
        }
        "get" => {
            let Some(config) = args.get_str("config") else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            };
            if !is_valid_uci_ident(config) {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            }
            if is_blocked_uci_read_package(config) {
                return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
            }
            let cfg_path = resolve_in_sysroot(sysroot, &format!("/etc/config/{config}"));
            if !cfg_path.is_file() {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
            }
            let Ok(pkg) = UciPackage::load(root, config) else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR));
            };
            let redact = mode != UbusRpcMode::Full;
            let section_opt = args.get_str("section");
            let option_opt = args.get_str("option");
            let type_opt = args.get_str("type");

            let parsed_secs = parse_uci_str(&pkg.render());
            if let Some(sec_ref) = section_opt {
                if !is_valid_uci_section_ref(sec_ref) {
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
                }
                let Some((idx, canonical_sec)) = resolve_uci_section_ref(&pkg, sec_ref) else {
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
                };
                if let Some(opt) = option_opt {
                    if !is_valid_uci_ident(opt) {
                        return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
                    }
                    if redact && is_secret_uci_option(opt) {
                        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
                    }
                    let list_vals = pkg.get_list(&canonical_sec, opt);
                    if !list_vals.is_empty() {
                        return rpc_result_value(
                            id,
                            ubus_ok(JsonValue::Object(vec![(
                                "value".into(),
                                JsonValue::Array(
                                    list_vals
                                        .into_iter()
                                        .map(|s| JsonValue::Str(s.to_string()))
                                        .collect(),
                                ),
                            )])),
                        );
                    }
                    if let Some(val) = pkg.get(&canonical_sec, opt) {
                        return rpc_result_value(
                            id,
                            ubus_ok(JsonValue::Object(vec![(
                                "value".into(),
                                JsonValue::Str(val.to_string()),
                            )])),
                        );
                    }
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
                }
                let Some(sec_parsed) = parsed_secs.get(idx) else {
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
                };
                let (_, sec_val) = uci_parsed_section_to_json(sec_parsed, idx, redact);
                return rpc_result_value(
                    id,
                    ubus_ok(JsonValue::Object(vec![("values".into(), sec_val)])),
                );
            }

            let mut values = Vec::new();
            for (idx, sec) in parsed_secs.iter().enumerate() {
                if let Some(want_type) = type_opt {
                    if sec.stype != want_type {
                        continue;
                    }
                }
                values.push(uci_parsed_section_to_json(sec, idx, redact));
            }
            rpc_result_value(
                id,
                ubus_ok(JsonValue::Object(vec![(
                    "values".into(),
                    JsonValue::Object(values),
                )])),
            )
        }
        "set" | "add" | "delete" | "commit" | "revert" => {
            if mode != UbusRpcMode::Full {
                return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
            }
            handle_uci_write(id, method, args, sysroot)
        }
        _ => rpc_result_value(id, ubus_status_only(UBUS_STATUS_METHOD_NOT_FOUND)),
    }
}

fn handle_uci_write(
    id: JsonValue,
    method: &str,
    args: &JsonValue,
    sysroot: Option<&Path>,
) -> JsonValue {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let Some(config) = args.get_str("config") else {
        return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
    };
    if !is_valid_uci_ident(config) {
        return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
    }
    if is_blocked_uci_write_package(config) {
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }

    match method {
        "commit" | "revert" => rpc_result_value(id, ubus_ok(JsonValue::Object(Vec::new()))),
        "set" => {
            let Some(section) = args.get_str("section") else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            };
            if !is_valid_uci_section_ref(section) {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            }
            let Some(values) = args.get_obj("values") else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            };
            let Ok(mut pkg) = UciPackage::load_or_empty(root, config) else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR));
            };
            let Some((_, canonical_sec)) = resolve_uci_section_ref(&pkg, section) else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
            };
            for (k, v) in values {
                if !is_valid_uci_ident(k) {
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
                }
                let safe_str = |s: &str| {
                    s.len() <= 512 && !s.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
                };
                match v {
                    JsonValue::Str(s) => {
                        if !safe_str(s) {
                            return rpc_result_value(
                                id,
                                ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT),
                            );
                        }
                        pkg.set(&canonical_sec, k, s);
                    }
                    JsonValue::Int(n) => {
                        pkg.set(&canonical_sec, k, &n.to_string());
                    }
                    JsonValue::Uint(n) => {
                        pkg.set(&canonical_sec, k, &n.to_string());
                    }
                    JsonValue::Bool(b) => {
                        pkg.set(&canonical_sec, k, if *b { "1" } else { "0" });
                    }
                    JsonValue::Array(arr) => {
                        let mut strs = Vec::with_capacity(arr.len());
                        for item in arr {
                            match item {
                                JsonValue::Str(s) => {
                                    if !safe_str(s) {
                                        return rpc_result_value(
                                            id,
                                            ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT),
                                        );
                                    }
                                    strs.push(s.clone());
                                }
                                JsonValue::Int(n) => strs.push(n.to_string()),
                                JsonValue::Uint(n) => strs.push(n.to_string()),
                                _ => {}
                            }
                        }
                        let refs: Vec<&str> = strs.iter().map(String::as_str).collect();
                        pkg.set_list(&canonical_sec, k, &refs);
                    }
                    _ => {}
                }
            }
            if pkg.save_if_dirty().is_err() {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR));
            }
            rpc_result_value(id, ubus_ok(JsonValue::Object(Vec::new())))
        }
        "add" => {
            let Some(stype) = args.get_str("type") else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            };
            if !is_valid_uci_ident(stype) {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            }
            let Ok(mut pkg) = UciPackage::load_or_empty(root, config) else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR));
            };
            let sec_name = if let Some(name) = args.get_str("name") {
                if !is_valid_uci_ident(name) {
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
                }
                pkg.ensure_named_section(stype, name);
                name.to_string()
            } else {
                let _type_idx = pkg.add_unnamed_section(stype);
                format!("cfg{:06x}", pkg.sections().len())
            };
            if pkg.save_if_dirty().is_err() {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR));
            }
            rpc_result_value(
                id,
                ubus_ok(JsonValue::Object(vec![(
                    "section".into(),
                    JsonValue::Str(sec_name),
                )])),
            )
        }
        "delete" => {
            let Some(section) = args.get_str("section") else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            };
            if !is_valid_uci_section_ref(section) {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
            }
            let Ok(mut pkg) = UciPackage::load(root, config) else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
            };
            let Some((_, canonical_sec)) = resolve_uci_section_ref(&pkg, section) else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
            };
            if let Some(opt) = args.get_str("option") {
                if !is_valid_uci_ident(opt) {
                    return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
                }
                pkg.delete_option(&canonical_sec, opt);
            } else {
                pkg.delete_section(&canonical_sec);
            }
            if pkg.save_if_dirty().is_err() {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR));
            }
            rpc_result_value(id, ubus_ok(JsonValue::Object(Vec::new())))
        }
        _ => rpc_result_value(id, ubus_status_only(UBUS_STATUS_METHOD_NOT_FOUND)),
    }
}

// ---------------------------------------------------------------------------
// Virtual object: `file` (STRICTLY READ-ONLY WHITELIST; NEVER exec/write/remove)
// ---------------------------------------------------------------------------

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn handle_file_call(
    id: JsonValue,
    method: &str,
    args: &JsonValue,
    sysroot: Option<&Path>,
) -> JsonValue {
    // Hard block: file.exec / file.write / file.remove / file.list are ALWAYS forbidden!
    if !matches!(method, "stat" | "read") {
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }
    let Some(req_path) = args.get_str("path") else {
        return rpc_result_value(id, ubus_status_only(UBUS_STATUS_INVALID_ARGUMENT));
    };
    if !FILE_READ_ALLOWLIST.contains(&req_path) {
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }

    let resolved = resolve_in_sysroot(sysroot, req_path);
    // Allow legitimate OS symlinks on exact-allowlisted files (e.g. /etc/os-release -> /usr/lib/os-release),
    // while ensuring the target is a regular file and never resolves to shadow/vault credentials.
    let Ok(meta) = fs::metadata(&resolved) else {
        return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
    };
    if !meta.is_file() {
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }
    if let Ok(canon) = fs::canonicalize(&resolved) {
        let canon_s = canon.to_string_lossy();
        if canon_s.ends_with("/etc/shadow") || canon_s.contains("/etc/ferro") {
            return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
        }
    }

    match method {
        "stat" => rpc_result_value(
            id,
            ubus_ok(JsonValue::Object(vec![
                ("path".into(), JsonValue::Str(req_path.into())),
                ("type".into(), JsonValue::Str("file".into())),
                ("size".into(), JsonValue::Uint(meta.len())),
                ("mode".into(), JsonValue::Uint(meta.mode() as u64)),
                ("atime".into(), JsonValue::Int(meta.atime())),
                ("mtime".into(), JsonValue::Int(meta.mtime())),
                ("ctime".into(), JsonValue::Int(meta.ctime())),
            ])),
        ),
        "read" => {
            let Ok(file) = fs::File::open(&resolved) else {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND));
            };
            let mut bytes = Vec::new();
            if file
                .take(MAX_FILE_READ_BYTES as u64)
                .read_to_end(&mut bytes)
                .is_err()
            {
                return rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR));
            }
            let as_base64 = args.get_bool("base64").unwrap_or(false);
            let data = if as_base64 {
                encode_base64(&bytes)
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            };
            rpc_result_value(
                id,
                ubus_ok(JsonValue::Object(vec![("data".into(), JsonValue::Str(data))])),
            )
        }
        _ => rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied"),
    }
}

// ---------------------------------------------------------------------------
// Whitelisted live `ubusd` bridge + short read cache
// ---------------------------------------------------------------------------

fn is_valid_ubus_suffix(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix.len() <= 48
        && !suffix.starts_with('-')
        && !suffix.starts_with('.')
        && !suffix.contains("..")
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_readonly_ubusd_call(object: &str, method: &str) -> bool {
    match (object, method) {
        ("system", "board" | "info")
        | ("network.interface", "dump" | "status")
        | ("network.device", "status")
        | ("network.wireless", "status")
        | ("service", "list")
        | ("dhcp", "ipv4leases" | "ipv6leases") => true,
        _ => {
            if let Some(suf) = object.strip_prefix("network.interface.") {
                is_valid_ubus_suffix(suf) && method == "status"
            } else if let Some(suf) = object.strip_prefix("hostapd.") {
                is_valid_ubus_suffix(suf) && matches!(method, "get_clients" | "get_status")
            } else {
                false
            }
        }
    }
}

fn is_fullmode_ubusd_write(object: &str, method: &str) -> bool {
    match (object, method) {
        ("system", "reboot") | ("network.interface", "up" | "down") => true,
        _ => {
            if let Some(suf) = object.strip_prefix("network.interface.") {
                is_valid_ubus_suffix(suf) && matches!(method, "up" | "down")
            } else if let Some(suf) = object.strip_prefix("hostapd.") {
                is_valid_ubus_suffix(suf) && method == "del_client"
            } else {
                false
            }
        }
    }
}

fn is_object_method_allowed(object: &str, method: &str, mode: UbusRpcMode) -> bool {
    match object {
        "session" => matches!(
            method,
            "login" | "access" | "get" | "set" | "list" | "destroy"
        ),
        "luci-rpc" => matches!(
            method,
            "getHostHints"
                | "getDHCPLeases"
                | "getNetworkDevices"
                | "getBoardJSON"
                | "getWirelessDevices"
        ),
        "iwinfo" => matches!(
            method,
            "devices"
                | "info"
                | "assoclist"
                | "freqlist"
                | "txpowerlist"
                | "countrylist"
                | "phyname"
        ),
        "uci" => {
            matches!(method, "configs" | "get")
                || (mode == UbusRpcMode::Full
                    && matches!(method, "set" | "add" | "delete" | "commit" | "revert"))
        }
        "file" => matches!(method, "stat" | "read"),
        _ => {
            is_readonly_ubusd_call(object, method)
                || (mode == UbusRpcMode::Full && is_fullmode_ubusd_write(object, method))
        }
    }
}

fn ubus_read_cache() -> &'static Mutex<BTreeMap<String, (u64, JsonValue)>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, (u64, JsonValue)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn strip_secret_keys_from_value(val: JsonValue) -> JsonValue {
    match val {
        JsonValue::Object(pairs) => JsonValue::Object(
            pairs
                .into_iter()
                .filter(|(k, _)| !is_secret_uci_option(k))
                .map(|(k, v)| (k, strip_secret_keys_from_value(v)))
                .collect(),
        ),
        JsonValue::Array(items) => {
            JsonValue::Array(items.into_iter().map(strip_secret_keys_from_value).collect())
        }
        other => other,
    }
}

/// Sanitize `network.wireless.status` in `readonly` mode: strip secret keys from every
/// `"config"` object (radio-level, `interfaces[*].config`, `vlans[*].config`, `stations[*].config`).
fn sanitize_wireless_status(val: JsonValue) -> JsonValue {
    match val {
        JsonValue::Object(pairs) => JsonValue::Object(
            pairs
                .into_iter()
                .map(|(k, v)| {
                    if k == "config" {
                        (k, strip_secret_keys_from_value(v))
                    } else {
                        (k, sanitize_wireless_status(v))
                    }
                })
                .collect(),
        ),
        JsonValue::Array(items) => {
            JsonValue::Array(items.into_iter().map(sanitize_wireless_status).collect())
        }
        other => other,
    }
}

/// Sanitize `service.list` in `readonly` mode: strip `command` argv and `env` map from every
/// `instances.*` object (and any secret keys inside `data`), keeping `running`/`pid`/`exit_code`.
fn sanitize_service_list(val: JsonValue) -> JsonValue {
    let JsonValue::Object(services) = val else {
        return val;
    };
    let clean_services = services
        .into_iter()
        .map(|(svc_name, svc_val)| {
            let clean_svc = match svc_val {
                JsonValue::Object(svc_fields) => JsonValue::Object(
                    svc_fields
                        .into_iter()
                        .map(|(fk, fv)| {
                            if fk != "instances" {
                                return (fk, fv);
                            }
                            let clean_instances = match fv {
                                JsonValue::Object(insts) => JsonValue::Object(
                                    insts
                                        .into_iter()
                                        .map(|(inst_name, inst_val)| {
                                            let clean_inst = match inst_val {
                                                JsonValue::Object(ifields) => JsonValue::Object(
                                                    ifields
                                                        .into_iter()
                                                        .filter(|(ik, _)| {
                                                            !matches!(ik.as_str(), "command" | "env")
                                                        })
                                                        .map(|(ik, iv)| {
                                                            if ik == "data" {
                                                                (ik, strip_secret_keys_from_value(iv))
                                                            } else {
                                                                (ik, iv)
                                                            }
                                                        })
                                                        .collect(),
                                                ),
                                                other => other,
                                            };
                                            (inst_name, clean_inst)
                                        })
                                        .collect(),
                                ),
                                other => other,
                            };
                            (fk, clean_instances)
                        })
                        .collect(),
                ),
                other => other,
            };
            (svc_name, clean_svc)
        })
        .collect();
    JsonValue::Object(clean_services)
}

fn sanitize_ubusd_response(
    object: &str,
    method: &str,
    mode: UbusRpcMode,
    val: JsonValue,
) -> JsonValue {
    if mode == UbusRpcMode::Full {
        return val;
    }
    match (object, method) {
        ("network.wireless", "status") => sanitize_wireless_status(val),
        ("service", "list") => sanitize_service_list(val),
        _ => val,
    }
}

fn build_ubus_read_cache_key(
    mode: UbusRpcMode,
    object: &str,
    method: &str,
    args_json: &str,
) -> String {
    format!("{}:{object}:{method}:{args_json}", mode.as_str())
}

fn handle_ubusd_bridge_call(
    id: JsonValue,
    object: &str,
    method: &str,
    args: &JsonValue,
    mode: UbusRpcMode,
    sysroot: Option<&Path>,
) -> JsonValue {
    let is_ro = is_readonly_ubusd_call(object, method);
    let is_rw = is_fullmode_ubusd_write(object, method);
    if !is_ro && !(mode == UbusRpcMode::Full && is_rw) {
        return rpc_error_value(id, RPC_ERR_ACCESS_DENIED, "Access denied");
    }

    let args_json = args.to_json_string();
    let cache_key = if is_ro && sysroot.is_none() {
        Some(build_ubus_read_cache_key(mode, object, method, &args_json))
    } else {
        None
    };

    if let Some(ref key) = cache_key {
        let now_ms = monotonic_ms();
        let guard = ubus_read_cache().lock().unwrap();
        if let Some((ts_ms, cached)) = guard.get(key) {
            if now_ms.saturating_sub(*ts_ms) <= UBUS_READ_CACHE_TTL_MS {
                return rpc_result_value(id, ubus_ok(cached.clone()));
            }
        }
    }

    // Sysroot / non-OpenWrt host fallback for `system.board` & `system.info`
    if !is_live_openwrt_sysroot(sysroot) {
        return match (object, method) {
            ("system", "board") => rpc_result_value(id, ubus_ok(build_system_board_fallback(sysroot))),
            ("system", "info") => rpc_result_value(id, ubus_ok(build_system_info_fallback(sysroot))),
            _ => rpc_result_value(id, ubus_status_only(UBUS_STATUS_NO_DATA)),
        };
    }

    let cmd_args: Vec<&str> = if args_json == "{}" {
        vec!["call", object, method]
    } else {
        vec!["call", object, method, &args_json]
    };

    match run_cmd_capture_timeout("ubus", &cmd_args, 3_000) {
        Ok((0, stdout, _)) => {
            let trimmed = stdout.trim();
            if trimmed.is_empty() {
                return rpc_result_value(id, ubus_ok(JsonValue::Object(Vec::new())));
            }
            match JsonValue::parse(trimmed) {
                Ok(val) => {
                    let sanitized = sanitize_ubusd_response(object, method, mode, val);
                    if let Some(key) = cache_key {
                        let now_ms = monotonic_ms();
                        let mut guard = ubus_read_cache().lock().unwrap();
                        if guard.len() >= UBUS_READ_CACHE_MAX_ENTRIES {
                            guard.clear();
                        }
                        guard.insert(key, (now_ms, sanitized.clone()));
                    }
                    rpc_result_value(id, ubus_ok(sanitized))
                }
                Err(_) => rpc_result_value(id, ubus_status_only(UBUS_STATUS_UNKNOWN_ERROR)),
            }
        }
        Ok(_) | Err(_) => rpc_result_value(id, ubus_status_only(UBUS_STATUS_NOT_FOUND)),
    }
}

fn build_system_board_fallback(sysroot: Option<&Path>) -> JsonValue {
    let caps = BoardCapabilities::detect(sysroot);
    let hostname = UciPackage::load_or_empty(sysroot.unwrap_or_else(|| Path::new("/")), "system")
        .ok()
        .and_then(|p| p.get("@system[0]", "hostname").map(str::to_string))
        .unwrap_or_else(|| "FerroOS".to_string());
    JsonValue::Object(vec![
        ("hostname".into(), JsonValue::Str(hostname)),
        ("model".into(), JsonValue::Str(caps.model)),
        ("board_name".into(), JsonValue::Str(caps.compatible)),
        ("system".into(), JsonValue::Str(caps.soc_model.into())),
        (
            "release".into(),
            JsonValue::Object(vec![
                ("distribution".into(), JsonValue::Str("FerroOS".into())),
                ("target".into(), JsonValue::Str(caps.target.into())),
            ]),
        ),
    ])
}

fn build_system_info_fallback(sysroot: Option<&Path>) -> JsonValue {
    let uptime = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/uptime"))
        .ok()
        .and_then(|s| s.split_ascii_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0);
    JsonValue::Object(vec![
        ("localtime".into(), JsonValue::Uint(realtime_sec())),
        ("uptime".into(), JsonValue::Uint(uptime)),
        (
            "load".into(),
            JsonValue::Array(vec![
                JsonValue::Uint(0),
                JsonValue::Uint(0),
                JsonValue::Uint(0),
            ]),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthConfig, CredentialSource};
    use crate::http::HttpRequest;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_sysroot(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro_ubus_rpc_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/lan1/statistics")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/zte-mld0/phy80211")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            dir.join("etc/os-release"),
            "NAME=\"FerroOS\"\nVERSION=\"6.2.4\"\n",
        )
        .unwrap();
        fs::write(dir.join("proc/uptime"), "12345.67 23456.78\n").unwrap();
        fs::write(
            dir.join("tmp/dhcp.leases"),
            "4102444800 aa:bb:cc:dd:ee:01 192.168.10.50 iphone 01:aa\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/arp"),
            "IP address HW type Flags HW address Mask Device\n\
             192.168.10.50 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n\
             192.168.10.60 0x1 0x2 11:22:33:44:55:66 * br-lan\n",
        )
        .unwrap();
        fs::write(dir.join("sys/class/net/lan1/operstate"), "up\n").unwrap();
        fs::write(dir.join("sys/class/net/lan1/address"), "c4:70:0b:11:22:33\n").unwrap();
        fs::write(dir.join("sys/class/net/lan1/mtu"), "1500\n").unwrap();
        fs::write(dir.join("sys/class/net/lan1/speed"), "2500\n").unwrap();
        fs::write(dir.join("sys/class/net/lan1/statistics/rx_bytes"), "4096\n").unwrap();
        fs::write(dir.join("sys/class/net/lan1/statistics/tx_bytes"), "8192\n").unwrap();
        fs::write(
            dir.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\n\
             config wifi-iface 'zte_wifi7_mlo'\n\tlist device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Ferro7'\n\toption key 'SuperSecretWifiKey'\n\toption ifname 'zte-mld0'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/system"),
            "config system\n\toption hostname 'FerroG100S'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/ferro_vault"),
            "config vault 'main'\n\toption secret 'TOPSECRET'\n",
        )
        .unwrap();
        dir
    }

    fn make_ubus_post(body: &str) -> HttpRequest {
        let mut req = HttpRequest {
            method: "POST".to_string(),
            target: "/ubus".to_string(),
            path: "/ubus".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        };
        req.headers
            .insert("host".to_string(), "192.168.10.1".to_string());
        req.headers
            .insert("content-type".to_string(), "application/json".to_string());
        req
    }

    fn login_sid(
        sr: &Path,
        auth: &AuthEngine,
        sessions: &UbusSessionStore,
        password: &str,
    ) -> String {
        let req = make_ubus_post(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"{password}"}}]}}"#
        ));
        let resp = handle_ubus_http_request(
            &req,
            Some(sr),
            auth,
            sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        assert_eq!(resp.status, 200);
        let j = JsonValue::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        let res = j.get_array("result").expect("login result");
        assert_eq!(res[0].as_u64(), Some(0));
        res[1]
            .get_str("ubus_rpc_session")
            .expect("ubus_rpc_session")
            .to_string()
    }

    #[test]
    fn empty_password_is_strictly_rejected_with_access_denied() {
        let sr = temp_sysroot("empty_pw");
        let shadow = sr.join("etc/shadow");
        fs::write(&shadow, "root::19000:0:99999:7:::\n").unwrap();
        let auth = AuthEngine::new(AuthConfig {
            require_auth: true,
            username: "root".into(),
            credential_source: CredentialSource::SystemShadow {
                shadow_path: shadow,
            },
            session_ttl_secs: 3600,
            session_idle_ttl_secs: crate::auth::DEFAULT_SESSION_IDLE_TTL_SECS,
            secure_cookie: false,
        });
        assert!(auth.is_password_empty());
        let sessions = UbusSessionStore::new();
        let req = make_ubus_post(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":""}}]}}"#
        ));
        let resp = handle_ubus_http_request(
            &req,
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        assert_eq!(resp.status, 200);
        let j = JsonValue::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        assert_eq!(j.get("error").unwrap().get_i64("code"), Some(RPC_ERR_ACCESS_DENIED));
        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn lan_only_and_csrf_guards_block_wan_and_cross_origin() {
        let sr = temp_sysroot("guards");
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Admin#2026"));
        let sessions = UbusSessionStore::new();
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"Admin#2026"}}]}}"#
        );

        // 1. WAN peer IP rejected with -32002
        let wan_resp = handle_ubus_http_request(
            &make_ubus_post(&body),
            Some(&sr),
            &auth,
            &sessions,
            Some("8.8.8.8"),
            None,
            false,
        );
        let wj = JsonValue::parse(std::str::from_utf8(&wan_resp.body).unwrap()).unwrap();
        assert_eq!(wj.get("error").unwrap().get_i64("code"), Some(RPC_ERR_ACCESS_DENIED));

        // 2. Cross-origin browser request from LAN rejected with -32002
        let mut xorig = make_ubus_post(&body);
        xorig
            .headers
            .insert("origin".into(), "http://evil.example".into());
        let xresp = handle_ubus_http_request(
            &xorig,
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let xj = JsonValue::parse(std::str::from_utf8(&xresp.body).unwrap()).unwrap();
        assert_eq!(xj.get("error").unwrap().get_i64("code"), Some(RPC_ERR_ACCESS_DENIED));

        // 3. Same-origin LAN browser request accepted
        let mut same = make_ubus_post(&body);
        same.headers
            .insert("origin".into(), "http://192.168.10.1".into());
        let sresp = handle_ubus_http_request(
            &same,
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let sj = JsonValue::parse(std::str::from_utf8(&sresp.body).unwrap()).unwrap();
        assert_eq!(sj.get_array("result").unwrap()[0].as_u64(), Some(0));

        // 4. Native client without Origin/Referer over LAN IPv6 ULA / link-local accepted
        assert!(is_allowed_ubus_peer_ip(Some("127.0.0.1")));
        assert!(is_allowed_ubus_peer_ip(Some("192.168.10.50")));
        assert!(is_allowed_ubus_peer_ip(Some("fd00::10")));
        assert!(is_allowed_ubus_peer_ip(Some("fe80::1%br-lan")));
        assert!(!is_allowed_ubus_peer_ip(Some("203.0.113.5")));
        assert!(!is_allowed_ubus_peer_ip(Some("240e:1234::1")));

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn batch_list_virtual_objects_file_whitelist_and_modes() {
        let sr = temp_sysroot("full_matrix");
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Admin#2026"));
        let sessions = UbusSessionStore::new();
        let sid = login_sid(&sr, &auth, &sessions, "Admin#2026");

        // Batch call exercising list, luci-rpc.*, iwinfo.*, uci.get (secret redacted), file.read, and blocks
        let batch_body = format!(
            r#"[
                {{"jsonrpc":"2.0","id":1,"method":"list","params":["{sid}","luci-*","iwinfo","file"]}},
                {{"jsonrpc":"2.0","id":2,"method":"call","params":["{sid}","luci-rpc","getHostHints",{{}}]}},
                {{"jsonrpc":"2.0","id":3,"method":"call","params":["{sid}","luci-rpc","getDHCPLeases",{{}}]}},
                {{"jsonrpc":"2.0","id":4,"method":"call","params":["{sid}","luci-rpc","getNetworkDevices",{{}}]}},
                {{"jsonrpc":"2.0","id":5,"method":"call","params":["{sid}","iwinfo","devices",{{}}]}},
                {{"jsonrpc":"2.0","id":6,"method":"call","params":["{sid}","uci","get",{{"config":"wireless","section":"zte_wifi7_mlo"}}]}},
                {{"jsonrpc":"2.0","id":7,"method":"call","params":["{sid}","uci","get",{{"config":"ferro_vault"}}]}},
                {{"jsonrpc":"2.0","id":8,"method":"call","params":["{sid}","file","read",{{"path":"/etc/os-release"}}]}},
                {{"jsonrpc":"2.0","id":9,"method":"call","params":["{sid}","file","read",{{"path":"/etc/shadow"}}]}},
                {{"jsonrpc":"2.0","id":10,"method":"call","params":["{sid}","file","read",{{"path":"/etc/../etc/shadow"}}]}},
                {{"jsonrpc":"2.0","id":11,"method":"call","params":["{sid}","file","exec",{{"command":"/bin/sh"}}]}},
                {{"jsonrpc":"2.0","id":12,"method":"call","params":["{sid}","system","reboot",{{}}]}},
                {{"jsonrpc":"2.0","id":13,"method":"call","params":["{sid}","uci","set",{{"config":"system","section":"@system[0]","values":{{"hostname":"Hacked"}}}}]}}
            ]"#
        );
        let resp = handle_ubus_http_request(
            &make_ubus_post(&batch_body),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        assert_eq!(resp.status, 200);
        let arr = JsonValue::parse(std::str::from_utf8(&resp.body).unwrap())
            .unwrap()
            .as_array()
            .unwrap()
            .to_vec();
        assert_eq!(arr.len(), 13);

        // 1: list matches globs
        let list_res = arr[0].get("result").unwrap();
        assert!(list_res.get("luci-rpc").is_some());
        assert!(list_res.get("iwinfo").is_some());
        assert!(list_res.get("file").is_some());
        assert!(list_res.get("uci").is_none());

        // 2: luci-rpc.getHostHints contains DHCP + ARP hosts
        let hints = &arr[1].get_array("result").unwrap()[1];
        assert_eq!(
            hints.get("AA:BB:CC:DD:EE:01").unwrap().get_str("name"),
            Some("iphone")
        );
        assert!(hints.get("11:22:33:44:55:66").is_some());

        // 3: luci-rpc.getDHCPLeases
        let leases = arr[2].get_array("result").unwrap()[1]
            .get_array("dhcp_leases")
            .unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].get_str("ipaddr"), Some("192.168.10.50"));

        // 4: luci-rpc.getNetworkDevices
        let devs = &arr[3].get_array("result").unwrap()[1];
        assert_eq!(devs.get("lan1").unwrap().get_bool("up"), Some(true));
        assert_eq!(devs.get("lan1").unwrap().get_i64("speed"), Some(2500));

        // 5: iwinfo.devices
        let wdevs = arr[4].get_array("result").unwrap()[1]
            .get_array("devices")
            .unwrap();
        assert_eq!(wdevs[0].as_str(), Some("zte-mld0"));

        // 6: uci.get returns SSID but redacts Wi-Fi key in readonly mode
        let wsec = arr[5].get_array("result").unwrap()[1].get("values").unwrap();
        assert_eq!(wsec.get_str("ssid"), Some("Ferro7"));
        assert!(wsec.get("key").is_none());

        // 7: ferro_vault blocked (-32002)
        assert_eq!(arr[6].get("error").unwrap().get_i64("code"), Some(RPC_ERR_ACCESS_DENIED));

        // 8: file.read on allowlisted /etc/os-release succeeds
        let osrel = arr[7].get_array("result").unwrap()[1].get_str("data").unwrap();
        assert!(osrel.contains("FerroOS"));

        // 9-13: /etc/shadow, path traversal, file.exec, system.reboot & uci.set in readonly ALL blocked (-32002)
        for idx in 8..=12 {
            assert_eq!(
                arr[idx].get("error").unwrap().get_i64("code"),
                Some(RPC_ERR_ACCESS_DENIED),
                "case index {idx} must return -32002"
            );
        }

        // Switch mode to `full`: uci.set on safe `system` works, while `file.exec` and `uci.set` on `dropbear` remain blocked!
        fs::write(
            sr.join("etc/config/ferro"),
            "config access 'access'\n\toption ubus_rpc_mode 'full'\n",
        )
        .unwrap();
        let full_batch = format!(
            r#"[
                {{"jsonrpc":"2.0","id":20,"method":"call","params":["{sid}","uci","set",{{"config":"system","section":"@system[0]","values":{{"hostname":"FerroFull"}}}}]}},
                {{"jsonrpc":"2.0","id":21,"method":"call","params":["{sid}","uci","set",{{"config":"dropbear","section":"@dropbear[0]","values":{{"PasswordAuth":"on"}}}}]}},
                {{"jsonrpc":"2.0","id":22,"method":"call","params":["{sid}","file","exec",{{"command":"/bin/id"}}]}}
            ]"#
        );
        let fresp = handle_ubus_http_request(
            &make_ubus_post(&full_batch),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let farr = JsonValue::parse(std::str::from_utf8(&fresp.body).unwrap())
            .unwrap()
            .as_array()
            .unwrap()
            .to_vec();
        assert_eq!(farr[0].get_array("result").unwrap()[0].as_u64(), Some(0));
        assert_eq!(
            UciPackage::load(&sr, "system")
                .unwrap()
                .get("@system[0]", "hostname"),
            Some("FerroFull")
        );
        assert_eq!(farr[1].get("error").unwrap().get_i64("code"), Some(RPC_ERR_ACCESS_DENIED));
        assert_eq!(farr[2].get("error").unwrap().get_i64("code"), Some(RPC_ERR_ACCESS_DENIED));

        // Password change invalidates all ubus sessions -> -32002
        assert_eq!(sessions.invalidate_all(), 1);
        let post_inv = handle_ubus_http_request(
            &make_ubus_post(&format!(
                r#"{{"jsonrpc":"2.0","id":30,"method":"call","params":["{sid}","system","board",{{}}]}}"#
            )),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let pij = JsonValue::parse(std::str::from_utf8(&post_inv.body).unwrap()).unwrap();
        assert_eq!(pij.get("error").unwrap().get_i64("code"), Some(RPC_ERR_ACCESS_DENIED));

        // Mode `off` returns HTTP 404
        fs::write(
            sr.join("etc/config/ferro"),
            "config access 'access'\n\toption ubus_rpc_mode 'off'\n",
        )
        .unwrap();
        let off_resp = handle_ubus_http_request(
            &make_ubus_post(&format!(
                r#"{{"jsonrpc":"2.0","id":31,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"Admin#2026"}}]}}"#
            )),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        assert_eq!(off_resp.status, 404);

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn uds_server_wires_post_ubus_and_invalidates_sessions_on_password_change() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use crate::http::extract_json_string;
        use crate::server::{ApidConfig, ApidServer};

        let sr = temp_sysroot("uds_ubus");
        let sock_dir = PathBuf::from(format!("/tmp/fubus_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sock_dir);
        fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join("a.sock");

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sr.clone()),
            tx_state_dir: Some(sr.join("tx_state")),
            auth: AuthConfig::for_test_only("root", "UbusInit#1"),
            blackbox_interval_ms: 5000,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start apid");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        // 1. Login via POST /ubus
        let ubus_login = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"UbusInit#1"}}]}}"#
        );
        let r1 = send(&format!(
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            ubus_login.len(),
            ubus_login
        ));
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "{r1}");
        let r1_body = r1.split_once("\r\n\r\n").unwrap().1;
        let sid = JsonValue::parse(r1_body).unwrap().get_array("result").unwrap()[1]
            .get_str("ubus_rpc_session")
            .unwrap()
            .to_string();

        // 2. Call system.board via POST /ubus with active sid
        let ubus_board = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"call","params":["{sid}","system","board",{{}}]}}"#
        );
        let r2 = send(&format!(
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            ubus_board.len(),
            ubus_board
        ));
        assert!(r2.contains("\"board_name\":\"zte,g100s-17n3\""), "{r2}");

        // 3. Change root password via /api/auth/password -> MUST invalidate all /ubus sessions!
        let api_login = r#"{"username":"root","password":"UbusInit#1"}"#;
        let lr = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            api_login.len(),
            api_login
        ));
        let cookie = lr
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf = extract_json_string(lr.split_once("\r\n\r\n").unwrap().1, "csrf_token").unwrap();
        let pw_body = r#"{"current_password":"UbusInit#1","new_password":"UbusNew#2"}"#;
        let pwr = send(&format!(
            "POST /api/auth/password HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            pw_body.len(),
            pw_body
        ));
        assert!(pwr.starts_with("HTTP/1.1 200 OK"), "{pwr}");

        // 4. Old /ubus sid MUST now fail with -32002 Access denied!
        let r3 = send(&format!(
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            ubus_board.len(),
            ubus_board
        ));
        assert!(r3.contains("-32002"), "{r3}");

        handle.stop();
        let _ = fs::remove_dir_all(&sr);
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn x_real_ip_spoof_rejected_and_rate_limit_keyed_on_authoritative_xff() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use crate::server::{ApidConfig, ApidServer};

        let sr = temp_sysroot("uds_xff_spoof");
        let sock_dir = PathBuf::from(format!("/tmp/fubus_xff_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sock_dir);
        fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join("a.sock");

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sr.clone()),
            tx_state_dir: Some(sr.join("tx_state")),
            auth: AuthConfig::for_test_only("root", "Admin#2026"),
            blackbox_interval_ms: 5000,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start apid");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        let login_ok = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"Admin#2026"}}]}}"#
        );

        // 1. Spoofed X-Real-IP: 127.0.0.1 MUST NOT override WAN X-Forwarded-For: 203.0.113.5
        let spoof_post = send(&format!(
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nX-Real-IP: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.5\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            login_ok.len(),
            login_ok
        ));
        assert!(spoof_post.starts_with("HTTP/1.1 200 OK"), "{spoof_post}");
        let sp_json = JsonValue::parse(spoof_post.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(
            sp_json.get("error").unwrap().get_i64("code"),
            Some(RPC_ERR_ACCESS_DENIED)
        );

        // 2. Multi-hop X-Forwarded-For uses rightmost authoritative IP (203.0.113.5 -> WAN -> -32002)
        let xff_chain = send(&format!(
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nX-Forwarded-For: 127.0.0.1, 203.0.113.5\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            login_ok.len(),
            login_ok
        ));
        let xc_json = JsonValue::parse(xff_chain.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(
            xc_json.get("error").unwrap().get_i64("code"),
            Some(RPC_ERR_ACCESS_DENIED)
        );

        // 3. OPTIONS /ubus from WAN peer MUST be blocked BEFORE OPTIONS handler (HTTP 403)
        let wan_opts = send(
            "OPTIONS /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nX-Real-IP: 127.0.0.1\r\nX-Forwarded-For: 203.0.113.5\r\n\r\n",
        );
        assert!(wan_opts.starts_with("HTTP/1.1 403"), "{wan_opts}");

        // 4. Rotating X-Real-IP MUST NOT bypass per-IP login rate-limit keyed on X-Forwarded-For
        let login_bad = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"WrongPassword"}}]}}"#
        );
        for attempt in 1..=5 {
            let r = send(&format!(
                "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nX-Real-IP: 192.168.10.{attempt}\r\nX-Forwarded-For: 192.168.10.99\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                login_bad.len(),
                login_bad
            ));
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
        }
        // 6th attempt with CORRECT password + different X-Real-IP is STILL rate-limited (-32002)!
        let r_locked = send(&format!(
            "POST /ubus HTTP/1.1\r\nHost: 192.168.10.1\r\nX-Real-IP: 192.168.10.200\r\nX-Forwarded-For: 192.168.10.99\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            login_ok.len(),
            login_ok
        ));
        let lk_json = JsonValue::parse(r_locked.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(
            lk_json.get("error").unwrap().get_i64("code"),
            Some(RPC_ERR_ACCESS_DENIED),
            "rotating X-Real-IP bypassed brute-force rate limit: {r_locked}"
        );

        handle.stop();
        let _ = fs::remove_dir_all(&sr);
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn inbound_lan_allowlist_rejects_cgnat_and_ietf_protocol_ranges() {
        // Permitted inbound LAN / loopback / link-local / ULA / IPv4-mapped equivalents
        for allowed in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.10.50",
            "127.0.0.1",
            "169.254.1.2",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1%br-lan",
            "::ffff:192.168.10.50",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.5.6",
        ] {
            assert!(
                is_allowed_ubus_peer_ip(Some(allowed)),
                "expected LAN IP {allowed} to be allowed"
            );
        }

        // Rejected: ISP CGNAT 100.64.0.0/10, IETF 192.0.0.0/24, public WAN, unspecified
        for denied in [
            "100.64.1.5",
            "100.127.255.254",
            "::ffff:100.64.1.5",
            "192.0.0.1",
            "192.0.0.254",
            "::ffff:192.0.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "0.0.0.0",
            "::",
            "203.0.113.5",
            "240e:1234::1",
        ] {
            assert!(
                !is_allowed_ubus_peer_ip(Some(denied)),
                "expected non-LAN IP {denied} to be rejected"
            );
        }

        let sr = temp_sysroot("cgnat_reject");
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Admin#2026"));
        let sessions = UbusSessionStore::new();
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"Admin#2026"}}]}}"#
        );
        for ip in ["100.64.1.5", "192.0.0.1"] {
            let resp = handle_ubus_http_request(
                &make_ubus_post(&body),
                Some(&sr),
                &auth,
                &sessions,
                Some(ip),
                None,
                false,
            );
            let j = JsonValue::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
            assert_eq!(
                j.get("error").unwrap().get_i64("code"),
                Some(RPC_ERR_ACCESS_DENIED),
                "{ip} POST /ubus must return -32002"
            );

            let mut opt_req = make_ubus_post("");
            opt_req.method = "OPTIONS".into();
            let opt_resp = handle_ubus_http_request(
                &opt_req,
                Some(&sr),
                &auth,
                &sessions,
                Some(ip),
                None,
                false,
            );
            assert_eq!(opt_resp.status, 403, "{ip} OPTIONS /ubus must return 403");
        }
        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn readonly_sanitizes_wireless_status_service_list_and_secret_uci_keys() {
        // 1. Expanded case-insensitive secret UCI key detection
        for secret in [
            "key",
            "KEY1",
            "key2",
            "key3",
            "key4",
            "r0kh",
            "R1KH",
            "passwd",
            "passphrase",
            "pwd",
            "privkey",
            "priv_key_pwd",
            "authkey",
            "apikey",
            "credential",
            "sub_url",
            "sae_password",
            "auth_secret",
            "rpc_secret",
        ] {
            assert!(is_secret_uci_option(secret), "must redact secret key '{secret}'");
        }
        for safe in ["ssid", "encryption", "key_mgmt", "channel", "htmode", "hostname"] {
            assert!(!is_secret_uci_option(safe), "must not redact safe key '{safe}'");
        }

        // 2. network.wireless.status sanitization in readonly vs full
        let raw_wireless = JsonValue::parse(
            r#"{
                "radio0": {
                    "up": true,
                    "config": {"band": "5g", "channel": "36", "auth_secret": "TOP1"},
                    "interfaces": [{
                        "section": "default_radio0",
                        "ifname": "phy0-ap0",
                        "config": {
                            "mode": "ap",
                            "ssid": "Ferro7",
                            "encryption": "sae-mixed",
                            "key": "WifiPass123",
                            "key1": "Wep1",
                            "sae_password": "SaeSecret",
                            "r0kh": ["aa:bb:cc:dd:ee:ff,nas,001122334455"],
                            "r1kh": ["aa:bb:cc:dd:ee:ff,aa:bb:cc:dd:ee:ff,001122334455"]
                        }
                    }]
                }
            }"#,
        )
        .unwrap();
        let ro_w = sanitize_ubusd_response(
            "network.wireless",
            "status",
            UbusRpcMode::ReadOnly,
            raw_wireless.clone(),
        );
        let r0_cfg = ro_w.get("radio0").unwrap().get("config").unwrap();
        assert_eq!(r0_cfg.get_str("channel"), Some("36"));
        assert!(r0_cfg.get("auth_secret").is_none());
        let vif_cfg = ro_w.get("radio0").unwrap().get_array("interfaces").unwrap()[0]
            .get("config")
            .unwrap();
        assert_eq!(vif_cfg.get_str("ssid"), Some("Ferro7"));
        for k in ["key", "key1", "sae_password", "r0kh", "r1kh"] {
            assert!(vif_cfg.get(k).is_none(), "readonly leaked wireless key {k}");
        }
        let full_w = sanitize_ubusd_response(
            "network.wireless",
            "status",
            UbusRpcMode::Full,
            raw_wireless,
        );
        assert_eq!(
            full_w.get("radio0").unwrap().get_array("interfaces").unwrap()[0]
                .get("config")
                .unwrap()
                .get_str("key"),
            Some("WifiPass123")
        );

        // 3. service.list sanitization strips command & env, keeps running/pid/exit_code
        let raw_svc = JsonValue::parse(
            r#"{
                "ddnsto": {
                    "instances": {
                        "instance1": {
                            "running": true,
                            "pid": 4321,
                            "exit_code": 0,
                            "command": ["/usr/bin/ddnsto", "-u", "SECRET_TOKEN"],
                            "env": {"RPC_SECRET": "SUPER_SECRET"},
                            "data": {"api_key": "LEAK", "version": "3.0"}
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        let ro_s = sanitize_ubusd_response("service", "list", UbusRpcMode::ReadOnly, raw_svc);
        let inst = ro_s
            .get("ddnsto")
            .unwrap()
            .get("instances")
            .unwrap()
            .get("instance1")
            .unwrap();
        assert_eq!(inst.get_bool("running"), Some(true));
        assert_eq!(inst.get_u64("pid"), Some(4321));
        assert_eq!(inst.get_i64("exit_code"), Some(0));
        assert!(inst.get("command").is_none());
        assert!(inst.get("env").is_none());
        assert!(inst.get("data").unwrap().get("api_key").is_none());
        assert_eq!(inst.get("data").unwrap().get_str("version"), Some("3.0"));

        // 4. Cache key isolates readonly vs full mode
        assert_ne!(
            build_ubus_read_cache_key(UbusRpcMode::ReadOnly, "service", "list", "{}"),
            build_ubus_read_cache_key(UbusRpcMode::Full, "service", "list", "{}")
        );

        // 5. Case-insensitive UCI package blocklists
        assert!(is_blocked_uci_read_package("FERRO_VAULT"));
        assert!(is_blocked_uci_write_package("DropBear"));
    }

    #[test]
    fn full_mode_login_acls_have_no_duplicate_keys_and_parse_strictly() {
        let sr = temp_sysroot("full_login_acls");
        fs::write(
            sr.join("etc/config/ferro"),
            "config access 'access'\n\toption ubus_rpc_mode 'full'\n",
        )
        .unwrap();
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Admin#2026"));
        let sessions = UbusSessionStore::new();
        let req = make_ubus_post(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{ZERO_UBUS_SID}","session","login",{{"username":"root","password":"Admin#2026"}}]}}"#
        ));
        let resp = handle_ubus_http_request(
            &req,
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        assert_eq!(resp.status, 200);
        // Strict JsonValue::parse rejects duplicate keys (such as duplicate `"system"`)!
        let parsed = JsonValue::parse(std::str::from_utf8(&resp.body).unwrap())
            .expect("full-mode login response must be strictly valid JSON with no duplicate keys");
        let acls = parsed.get_array("result").unwrap()[1].get("acls").unwrap();
        let ubus_acl = acls.get("ubus").unwrap();
        assert!(ubus_acl
            .get_array("system")
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("reboot")));
        assert!(ubus_acl
            .get_array("uci")
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("set")));
        assert!(ubus_acl
            .get_array("network.interface")
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("up")));
        assert!(ubus_acl
            .get_array("hostapd.*")
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("del_client")));
        assert!(acls.get("access-group").unwrap().get("write").is_some());
        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn rpc_list_supports_standard_uhttpd_mod_ubus_shapes_and_rejects_bad_types() {
        let sr = temp_sysroot("list_compat");
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Admin#2026"));
        let sessions = UbusSessionStore::new();
        let sid = login_sid(&sr, &auth, &sessions, "Admin#2026");

        let call = |body: &str| -> JsonValue {
            let resp = handle_ubus_http_request(
                &make_ubus_post(body),
                Some(&sr),
                &auth,
                &sessions,
                Some("192.168.10.50"),
                None,
                false,
            );
            assert_eq!(resp.status, 200);
            JsonValue::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap()
        };

        // Shape (a): omitted params & null params -> JSON array of object names
        for body in [
            r#"{"jsonrpc":"2.0","id":1,"method":"list"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"list","params":null}"#,
        ] {
            let j = call(body);
            let arr = j.get_array("result").expect("omitted/null params -> array");
            assert!(arr.iter().any(|v| v.as_str() == Some("luci-rpc")));
            assert!(arr.iter().any(|v| v.as_str() == Some("system")));
        }

        // Shape (c): standard uhttpd-mod-ubus glob arrays (`[]`, `["hostapd.*"]`, `["luci-*","iwinfo"]`)
        let empty_glob = call(r#"{"jsonrpc":"2.0","id":3,"method":"list","params":[]}"#);
        assert!(empty_glob.get("result").unwrap().get("luci-rpc").is_some());
        assert!(empty_glob.get("result").unwrap().get("system").is_some());

        let hostapd_glob = call(r#"{"jsonrpc":"2.0","id":4,"method":"list","params":["hostapd.*"]}"#);
        assert!(hostapd_glob.get("error").is_none());
        assert!(matches!(hostapd_glob.get("result"), Some(JsonValue::Object(_))));

        let filtered = call(r#"{"jsonrpc":"2.0","id":5,"method":"list","params":["luci-*","iwinfo"]}"#);
        let fmap = filtered.get("result").unwrap();
        assert!(fmap.get("luci-rpc").is_some());
        assert!(fmap.get("iwinfo").is_some());
        assert!(fmap.get("uci").is_none());

        // Shape (b): 32-hex SID in params[0] validated via session store
        let with_sid = call(&format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"list","params":["{sid}","file"]}}"#
        ));
        assert!(with_sid.get("result").unwrap().get("file").is_some());
        assert!(with_sid.get("result").unwrap().get("uci").is_none());

        let bad_sid = call(&format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"list","params":["{ZERO_UBUS_SID}","*"]}}"#
        ));
        assert_eq!(
            bad_sid.get("error").unwrap().get_i64("code"),
            Some(RPC_ERR_ACCESS_DENIED)
        );
        let expired_sid = call(
            r#"{"jsonrpc":"2.0","id":8,"method":"list","params":["deadbeefdeadbeefdeadbeefdeadbeef","*"]}"#,
        );
        assert_eq!(
            expired_sid.get("error").unwrap().get_i64("code"),
            Some(RPC_ERR_ACCESS_DENIED)
        );

        // GHSA-8m22-f4hp-hpp4: non-string pattern elements or > 32 patterns -> -32602
        for bad in [
            r#"{"jsonrpc":"2.0","id":9,"method":"list","params":[123]}"#,
            r#"{"jsonrpc":"2.0","id":10,"method":"list","params":[null]}"#,
            r#"{"jsonrpc":"2.0","id":11,"method":"list","params":[{}]}"#,
            r#"{"jsonrpc":"2.0","id":12,"method":"list","params":"not-array"}"#,
        ] {
            let j = call(bad);
            assert_eq!(
                j.get("error").unwrap().get_i64("code"),
                Some(RPC_ERR_INVALID_PARAMS),
                "bad list params must return -32602: {bad}"
            );
        }
        let many: Vec<&str> = (0..33).map(|_| "\"*\"").collect();
        let too_many = call(&format!(
            r#"{{"jsonrpc":"2.0","id":13,"method":"list","params":[{}]}}"#,
            many.join(",")
        ));
        assert_eq!(
            too_many.get("error").unwrap().get_i64("code"),
            Some(RPC_ERR_INVALID_PARAMS)
        );

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn uci_write_preserves_0600_mode_and_cfg_hex_anonymous_roundtrip() {
        use std::os::unix::fs::PermissionsExt;

        let sr = temp_sysroot("uci_0600_cfg");
        fs::write(
            sr.join("etc/config/ferro"),
            "config access 'access'\n\toption ubus_rpc_mode 'full'\n",
        )
        .unwrap();
        let sys_cfg = sr.join("etc/config/system");
        fs::set_permissions(&sys_cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Admin#2026"));
        let sessions = UbusSessionStore::new();
        let sid = login_sid(&sr, &auth, &sessions, "Admin#2026");

        let rpc = |body: &str| -> JsonValue {
            let resp = handle_ubus_http_request(
                &make_ubus_post(body),
                Some(&sr),
                &auth,
                &sessions,
                Some("192.168.10.50"),
                None,
                false,
            );
            assert_eq!(resp.status, 200);
            JsonValue::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap()
        };

        // 1. uci.get whole config exposes anonymous section as cfg000001
        let all = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{sid}","uci","get",{{"config":"system"}}]}}"#
        ));
        let vals = all.get_array("result").unwrap()[1].get("values").unwrap();
        assert_eq!(
            vals.get("cfg000001").unwrap().get_str("hostname"),
            Some("FerroG100S")
        );

        // 2. uci.get by cfg000001 (section + option) succeeds
        let opt_get = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"call","params":["{sid}","uci","get",{{"config":"system","section":"cfg000001","option":"hostname"}}]}}"#
        ));
        assert_eq!(
            opt_get.get_array("result").unwrap()[1].get_str("value"),
            Some("FerroG100S")
        );

        // 3. uci.set on cfg000001 updates value AND preserves 0o600 file mode
        let set_res = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"call","params":["{sid}","uci","set",{{"config":"system","section":"cfg000001","values":{{"hostname":"AnonUpdated"}}}}]}}"#
        ));
        assert_eq!(set_res.get_array("result").unwrap()[0].as_u64(), Some(0));
        assert_eq!(
            fs::metadata(&sys_cfg).unwrap().permissions().mode() & 0o777,
            0o600,
            "uci.set MUST preserve 0o600 permissions"
        );
        let opt_get2 = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"call","params":["{sid}","uci","get",{{"config":"system","section":"cfg000001","option":"hostname"}}]}}"#
        ));
        assert_eq!(
            opt_get2.get_array("result").unwrap()[1].get_str("value"),
            Some("AnonUpdated")
        );

        // 4. uci.add anonymous -> returns cfg000002 -> uci.set -> uci.get -> uci.delete, still 0o600
        let add_res = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"call","params":["{sid}","uci","add",{{"config":"system","type":"led"}}]}}"#
        ));
        let new_sec = add_res.get_array("result").unwrap()[1]
            .get_str("section")
            .unwrap()
            .to_string();
        assert_eq!(new_sec, "cfg000002");
        assert_eq!(
            fs::metadata(&sys_cfg).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let set_led = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"call","params":["{sid}","uci","set",{{"config":"system","section":"{new_sec}","values":{{"name":"lan5"}}}}]}}"#
        ));
        assert_eq!(set_led.get_array("result").unwrap()[0].as_u64(), Some(0));
        let get_led = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"call","params":["{sid}","uci","get",{{"config":"system","section":"{new_sec}","option":"name"}}]}}"#
        ));
        assert_eq!(
            get_led.get_array("result").unwrap()[1].get_str("value"),
            Some("lan5")
        );

        let del_led = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"call","params":["{sid}","uci","delete",{{"config":"system","section":"{new_sec}"}}]}}"#
        ));
        assert_eq!(del_led.get_array("result").unwrap()[0].as_u64(), Some(0));
        assert_eq!(
            fs::metadata(&sys_cfg).unwrap().permissions().mode() & 0o777,
            0o600,
            "uci.delete MUST preserve 0o600 permissions"
        );
        let after_del = rpc(&format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"call","params":["{sid}","uci","get",{{"config":"system","section":"{new_sec}"}}]}}"#
        ));
        assert_eq!(
            after_del.get_array("result").unwrap()[0].as_u64(),
            Some(UBUS_STATUS_NOT_FOUND)
        );

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn minor_hardenings_assoclist_sec_fetch_site_bounded_read_and_session_cap() {
        // 1. iwinfo.assoclist exact match or '.' link suffix (no phy0-ap10 over-match)
        assert!(iwinfo_ifname_matches("phy0-ap1", "phy0-ap1"));
        assert!(iwinfo_ifname_matches("phy0-ap1.0", "phy0-ap1"));
        assert!(iwinfo_ifname_matches("phy0-ap1.sta1", "phy0-ap1"));
        assert!(!iwinfo_ifname_matches("phy0-ap10", "phy0-ap1"));
        assert!(!iwinfo_ifname_matches("phy0-ap1-guest", "phy0-ap1"));

        let sr = temp_sysroot("minor_hardening");
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Admin#2026"));
        let sessions = UbusSessionStore::new();
        let sid = login_sid(&sr, &auth, &sessions, "Admin#2026");

        // 2. Sec-Fetch-Site: cross-site rejected even without Origin/Referer
        let mut xsite_post = make_ubus_post(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"call","params":["{sid}","system","board",{{}}]}}"#
        ));
        xsite_post
            .headers
            .insert("sec-fetch-site".into(), "cross-site".into());
        let xr = handle_ubus_http_request(
            &xsite_post,
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let xj = JsonValue::parse(std::str::from_utf8(&xr.body).unwrap()).unwrap();
        assert_eq!(
            xj.get("error").unwrap().get_i64("code"),
            Some(RPC_ERR_ACCESS_DENIED)
        );
        let mut xsite_opt = make_ubus_post("");
        xsite_opt.method = "OPTIONS".into();
        xsite_opt
            .headers
            .insert("sec-fetch-site".into(), "cross-site".into());
        let xor = handle_ubus_http_request(
            &xsite_opt,
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        assert_eq!(xor.status, 403);

        // 3. file.read bounded to MAX_FILE_READ_BYTES (128 KiB) via .take()
        let big = "A".repeat(MAX_FILE_READ_BYTES + 4096);
        fs::write(sr.join("tmp/dhcp.leases"), &big).unwrap();
        let fr = handle_ubus_http_request(
            &make_ubus_post(&format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"call","params":["{sid}","file","read",{{"path":"/tmp/dhcp.leases"}}]}}"#
            )),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let fj = JsonValue::parse(std::str::from_utf8(&fr.body).unwrap()).unwrap();
        let read_data = fj.get_array("result").unwrap()[1].get_str("data").unwrap();
        assert_eq!(read_data.len(), MAX_FILE_READ_BYTES);

        // 4. session.set caps total per-session data to <= 4 KiB
        let ok_set = handle_ubus_http_request(
            &make_ubus_post(&format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"call","params":["{sid}","session","set",{{"values":{{"theme":"dark"}}}}]}}"#
            )),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let okj = JsonValue::parse(std::str::from_utf8(&ok_set.body).unwrap()).unwrap();
        assert_eq!(okj.get_array("result").unwrap()[0].as_u64(), Some(0));

        let huge_val = "X".repeat(MAX_UBUS_SESSION_DATA_BYTES + 128);
        let big_set = handle_ubus_http_request(
            &make_ubus_post(&format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"call","params":["{sid}","session","set",{{"values":{{"blob":"{huge_val}"}}}}]}}"#
            )),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let bigj = JsonValue::parse(std::str::from_utf8(&big_set.body).unwrap()).unwrap();
        assert_eq!(
            bigj.get_array("result").unwrap()[0].as_u64(),
            Some(UBUS_STATUS_INVALID_ARGUMENT)
        );
        // Existing small session data preserved atomically
        let get_sess = handle_ubus_http_request(
            &make_ubus_post(&format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"call","params":["{sid}","session","get",{{"keys":["theme","blob"]}}]}}"#
            )),
            Some(&sr),
            &auth,
            &sessions,
            Some("192.168.10.50"),
            None,
            false,
        );
        let gsj = JsonValue::parse(std::str::from_utf8(&get_sess.body).unwrap()).unwrap();
        let gvals = gsj.get_array("result").unwrap()[1].get("values").unwrap();
        assert_eq!(gvals.get_str("theme"), Some("dark"));
        assert!(gvals.get("blob").is_none());

        let _ = fs::remove_dir_all(&sr);
    }
}
