// SPDX-License-Identifier: GPL-2.0-only
//! Lazy `dlopen("libssl.so.3")` / `dlopen("libcrypto.so.3")` TLS 1.2/1.3 & SNI certificate store.
//!
//! Strictly ZERO compile-time/link-time dependency on `libssl` or `libcrypto` (zero `DT_NEEDED`).
//! Libraries are resolved lazily at runtime via POSIX `dlopen`/`dlsym` only when TLS is active.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, SystemTime};

use ferro_common::tx::resolve_sysroot_path;
use zte_sys::libc_ffi::{self, monotonic_ms, poll, pollfd, POLLERR, POLLHUP, POLLIN};

use crate::config::GateConfig;

const RTLD_LAZY: c_int = 1;
#[cfg(target_os = "macos")]
const RTLD_LOCAL: c_int = 4;
#[cfg(not(target_os = "macos"))]
const RTLD_LOCAL: c_int = 0;

// OpenSSL 3.x ABI constants
const SSL_FILETYPE_PEM: c_int = 1;
const SSL_OP_ENABLE_KTLS: u64 = 0x8;
const SSL_CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53;
const SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const TLS1_2_VERSION: c_long = 0x0303;
const TLSEXT_NAMETYPE_HOST_NAME: c_int = 0;
const SSL_TLSEXT_ERR_OK: c_int = 0;
const SSL_TLSEXT_ERR_NOACK: c_int = 3;

const SSL_ERROR_NONE: c_int = 0;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;
const SSL_ERROR_SYSCALL: c_int = 5;
const SSL_ERROR_ZERO_RETURN: c_int = 6;

/// Bounded TLS handshake timeout enforced before `SSL_accept` to block pre-WAF slowloris hangs.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[repr(C)]
pub struct SSL_METHOD {
    _private: [u8; 0],
}
#[repr(C)]
pub struct SSL_CTX {
    _private: [u8; 0],
}
#[repr(C)]
pub struct SSL {
    _private: [u8; 0],
}

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
}

type FnTlsServerMethod = unsafe extern "C" fn() -> *const SSL_METHOD;
type FnSslCtxNew = unsafe extern "C" fn(*const SSL_METHOD) -> *mut SSL_CTX;
type FnSslCtxFree = unsafe extern "C" fn(*mut SSL_CTX);
type FnSslCtxUseCertChain = unsafe extern "C" fn(*mut SSL_CTX, *const c_char) -> c_int;
type FnSslCtxUsePrivKey = unsafe extern "C" fn(*mut SSL_CTX, *const c_char, c_int) -> c_int;
type FnSslCtxCheckPrivKey = unsafe extern "C" fn(*const SSL_CTX) -> c_int;
type FnSslCtxSetOptions = unsafe extern "C" fn(*mut SSL_CTX, u64) -> u64;
type FnSslCtxCtrl = unsafe extern "C" fn(*mut SSL_CTX, c_int, c_long, *mut c_void) -> c_long;
type FnSslCtxCallbackCtrl =
    unsafe extern "C" fn(*mut SSL_CTX, c_int, Option<unsafe extern "C" fn()>) -> c_long;
type FnSslNew = unsafe extern "C" fn(*mut SSL_CTX) -> *mut SSL;
type FnSslFree = unsafe extern "C" fn(*mut SSL);
type FnSslSetFd = unsafe extern "C" fn(*mut SSL, c_int) -> c_int;
type FnSslSetSslCtx = unsafe extern "C" fn(*mut SSL, *mut SSL_CTX) -> *mut SSL_CTX;
type FnSslGetServername = unsafe extern "C" fn(*const SSL, c_int) -> *const c_char;
type FnSslAccept = unsafe extern "C" fn(*mut SSL) -> c_int;
type FnSslRead = unsafe extern "C" fn(*mut SSL, *mut c_void, c_int) -> c_int;
type FnSslWrite = unsafe extern "C" fn(*mut SSL, *const c_void, c_int) -> c_int;
type FnSslShutdown = unsafe extern "C" fn(*mut SSL) -> c_int;
type FnSslGetError = unsafe extern "C" fn(*const SSL, c_int) -> c_int;
type FnSslPending = unsafe extern "C" fn(*const SSL) -> c_int;

/// Lazily resolved OpenSSL 3.x dynamic function table.
pub struct SslApi {
    _handle: *mut c_void,
    pub tls_server_method: FnTlsServerMethod,
    pub ssl_ctx_new: FnSslCtxNew,
    pub ssl_ctx_free: FnSslCtxFree,
    pub ssl_ctx_use_certificate_chain_file: FnSslCtxUseCertChain,
    pub ssl_ctx_use_private_key_file: FnSslCtxUsePrivKey,
    pub ssl_ctx_check_private_key: FnSslCtxCheckPrivKey,
    pub ssl_ctx_set_options: Option<FnSslCtxSetOptions>,
    pub ssl_ctx_ctrl: FnSslCtxCtrl,
    pub ssl_ctx_callback_ctrl: Option<FnSslCtxCallbackCtrl>,
    pub ssl_new: FnSslNew,
    pub ssl_free: FnSslFree,
    pub ssl_set_fd: FnSslSetFd,
    pub ssl_set_ssl_ctx: FnSslSetSslCtx,
    pub ssl_get_servername: FnSslGetServername,
    pub ssl_accept: FnSslAccept,
    pub ssl_read: FnSslRead,
    pub ssl_write: FnSslWrite,
    pub ssl_shutdown: FnSslShutdown,
    pub ssl_get_error: FnSslGetError,
    pub ssl_pending: Option<FnSslPending>,
}

// Function pointers resolved from a process-lifetime dlopen handle are immutable and thread-safe.
unsafe impl Send for SslApi {}
unsafe impl Sync for SslApi {}

static SSL_API: OnceLock<Option<SslApi>> = OnceLock::new();

#[cfg(not(target_os = "macos"))]
const LIBSSL_CANDIDATES: &[&[u8]] = &[b"libssl.so.3\0"];

#[cfg(target_os = "macos")]
const LIBSSL_CANDIDATES: &[&[u8]] = &[
    b"libssl.3.dylib\0",
    b"/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib\0",
    b"/opt/homebrew/lib/libssl.3.dylib\0",
    b"/usr/local/opt/openssl@3/lib/libssl.3.dylib\0",
    b"/opt/homebrew/opt/openssl/lib/libssl.dylib\0",
];

#[cfg(not(target_os = "macos"))]
const LIBCRYPTO_CANDIDATES: &[&[u8]] = &[b"libcrypto.so.3\0"];

#[cfg(target_os = "macos")]
const LIBCRYPTO_CANDIDATES: &[&[u8]] = &[
    b"libcrypto.3.dylib\0",
    b"/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib\0",
    b"/opt/homebrew/lib/libcrypto.3.dylib\0",
    b"/usr/local/opt/openssl@3/lib/libcrypto.3.dylib\0",
    b"/opt/homebrew/opt/openssl/lib/libcrypto.dylib\0",
];

unsafe fn resolve_sym<T>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn open_first_lib(candidates: &[&[u8]]) -> *mut c_void {
    let flags = RTLD_LAZY | RTLD_LOCAL;
    for &name in candidates {
        let h = unsafe { dlopen(name.as_ptr() as *const c_char, flags) };
        if !h.is_null() {
            return h;
        }
    }
    ptr::null_mut()
}

/// Lazily load `libssl.so.3` (or macOS test fallback) once per process.
pub fn ssl_api() -> Option<&'static SslApi> {
    SSL_API
        .get_or_init(|| {
            let handle = open_first_lib(LIBSSL_CANDIDATES);
            if handle.is_null() {
                return None;
            }
            unsafe {
                let api = SslApi {
                    _handle: handle,
                    tls_server_method: match resolve_sym(handle, b"TLS_server_method\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_ctx_new: match resolve_sym(handle, b"SSL_CTX_new\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_ctx_free: match resolve_sym(handle, b"SSL_CTX_free\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_ctx_use_certificate_chain_file: match resolve_sym(
                        handle,
                        b"SSL_CTX_use_certificate_chain_file\0",
                    ) {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_ctx_use_private_key_file: match resolve_sym(
                        handle,
                        b"SSL_CTX_use_PrivateKey_file\0",
                    ) {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_ctx_check_private_key: match resolve_sym(
                        handle,
                        b"SSL_CTX_check_private_key\0",
                    ) {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_ctx_set_options: resolve_sym(handle, b"SSL_CTX_set_options\0"),
                    ssl_ctx_ctrl: match resolve_sym(handle, b"SSL_CTX_ctrl\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_ctx_callback_ctrl: resolve_sym(handle, b"SSL_CTX_callback_ctrl\0"),
                    ssl_new: match resolve_sym(handle, b"SSL_new\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_free: match resolve_sym(handle, b"SSL_free\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_set_fd: match resolve_sym(handle, b"SSL_set_fd\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_set_ssl_ctx: match resolve_sym(handle, b"SSL_set_SSL_CTX\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_get_servername: match resolve_sym(handle, b"SSL_get_servername\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_accept: match resolve_sym(handle, b"SSL_accept\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_read: match resolve_sym(handle, b"SSL_read\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_write: match resolve_sym(handle, b"SSL_write\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_shutdown: match resolve_sym(handle, b"SSL_shutdown\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_get_error: match resolve_sym(handle, b"SSL_get_error\0") {
                        Some(f) => f,
                        None => {
                            let _ = dlclose(handle);
                            return None;
                        }
                    },
                    ssl_pending: resolve_sym(handle, b"SSL_pending\0"),
                };
                Some(api)
            }
        })
        .as_ref()
}

#[derive(Debug, Clone, Default)]
pub struct TlsCapabilities {
    pub libssl_available: bool,
    pub libcrypto_available: bool,
    pub ktls_supported: bool,
}

/// OpenSSL / kernel TLS capabilities never change during the process lifetime.
/// Cache the result so every `/api/gate/*` GET does not repeat `dlopen` + `SSL_CTX_new`.
static TLS_CAPS_CACHE: OnceLock<TlsCapabilities> = OnceLock::new();

pub fn probe_tls_capabilities() -> TlsCapabilities {
    TLS_CAPS_CACHE
        .get_or_init(probe_tls_capabilities_uncached)
        .clone()
}

fn probe_tls_capabilities_uncached() -> TlsCapabilities {
    let api = ssl_api();
    let libssl_available = api.is_some();

    let crypto_handle = open_first_lib(LIBCRYPTO_CANDIDATES);
    let libcrypto_available = !crypto_handle.is_null();
    if !crypto_handle.is_null() {
        unsafe {
            let _ = dlclose(crypto_handle);
        }
    }

    let ktls_supported = match api {
        Some(api) => {
            #[cfg(target_os = "linux")]
            {
                let kernel_tls = Path::new("/proc/net/tls_stat").exists()
                    || Path::new("/sys/module/tls").exists();
                if kernel_tls {
                    probe_openssl_ktls_option(api)
                } else {
                    false
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = api;
                false
            }
        }
        None => false,
    };

    TlsCapabilities {
        libssl_available,
        libcrypto_available,
        ktls_supported,
    }
}

#[cfg(target_os = "linux")]
fn probe_openssl_ktls_option(api: &SslApi) -> bool {
    let Some(set_opts) = api.ssl_ctx_set_options else {
        return false;
    };
    unsafe {
        let meth = (api.tls_server_method)();
        if meth.is_null() {
            return false;
        }
        let ctx = (api.ssl_ctx_new)(meth);
        if ctx.is_null() {
            return false;
        }
        let opts = set_opts(ctx, SSL_OP_ENABLE_KTLS);
        (api.ssl_ctx_free)(ctx);
        (opts & SSL_OP_ENABLE_KTLS) != 0
    }
}

/// Owned `SSL_CTX*` that calls `SSL_CTX_free` on drop.
struct OwnedSslCtx {
    api: &'static SslApi,
    raw: *mut SSL_CTX,
}

unsafe impl Send for OwnedSslCtx {}
unsafe impl Sync for OwnedSslCtx {}

impl OwnedSslCtx {
    fn from_pem_pair(
        api: &'static SslApi,
        fullchain_path: &Path,
        privkey_path: &Path,
    ) -> Result<Self, String> {
        let chain_c = path_to_cstring(fullchain_path)?;
        let key_c = path_to_cstring(privkey_path)?;
        unsafe {
            let meth = (api.tls_server_method)();
            if meth.is_null() {
                return Err("TLS_server_method returned null".to_string());
            }
            let ctx = (api.ssl_ctx_new)(meth);
            if ctx.is_null() {
                return Err("SSL_CTX_new failed".to_string());
            }
            let owned = Self { api, raw: ctx };
            // Enforce TLS 1.2 minimum.
            let _ = (api.ssl_ctx_ctrl)(
                ctx,
                SSL_CTRL_SET_MIN_PROTO_VERSION,
                TLS1_2_VERSION,
                ptr::null_mut(),
            );
            // Opportunistically enable kTLS if supported by libssl & kernel.
            if let Some(set_opts) = api.ssl_ctx_set_options {
                let _ = set_opts(ctx, SSL_OP_ENABLE_KTLS);
            }
            if (api.ssl_ctx_use_certificate_chain_file)(ctx, chain_c.as_ptr()) != 1 {
                return Err(format!(
                    "SSL_CTX_use_certificate_chain_file failed for {}",
                    fullchain_path.display()
                ));
            }
            if (api.ssl_ctx_use_private_key_file)(ctx, key_c.as_ptr(), SSL_FILETYPE_PEM) != 1 {
                return Err(format!(
                    "SSL_CTX_use_PrivateKey_file failed for {}",
                    privkey_path.display()
                ));
            }
            if (api.ssl_ctx_check_private_key)(ctx) != 1 {
                return Err(format!(
                    "SSL_CTX_check_private_key mismatch for {}",
                    privkey_path.display()
                ));
            }
            Ok(owned)
        }
    }
}

impl Drop for OwnedSslCtx {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe {
                (self.api.ssl_ctx_free)(self.raw);
            }
            self.raw = ptr::null_mut();
        }
    }
}

fn path_to_cstring(p: &Path) -> Result<CString, String> {
    let s = p
        .to_str()
        .ok_or_else(|| format!("non-UTF8 cert path: {}", p.display()))?;
    CString::new(s).map_err(|_| format!("NUL byte in cert path: {}", p.display()))
}

/// Immutable SNI lookup table referenced by OpenSSL's SNI callback.
struct CertLookup {
    api: &'static SslApi,
    by_id: BTreeMap<String, Arc<OwnedSslCtx>>,
    exact: BTreeMap<String, Arc<OwnedSslCtx>>,
    /// Stored as lowercase suffix including leading dot (e.g. `.example.com` for `*.example.com`),
    /// sorted longest-suffix first so most-specific wildcard wins.
    wildcards: Vec<(String, Arc<OwnedSslCtx>)>,
    fallback: Option<Arc<OwnedSslCtx>>,
}

impl CertLookup {
    fn resolve_sni(&self, sni: &str) -> Option<&Arc<OwnedSslCtx>> {
        let host = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        if let Some(ctx) = self.exact.get(&host) {
            return Some(ctx);
        }
        for (suffix, ctx) in &self.wildcards {
            // `*.example.com` matches `a.example.com` (and `a.b.example.com`), never bare `example.com`.
            if host.len() > suffix.len() && host.ends_with(suffix.as_str()) {
                return Some(ctx);
            }
        }
        None
    }

    fn select(&self, preferred_cert_id: Option<&str>, sni: Option<&str>) -> Option<&Arc<OwnedSslCtx>> {
        if let Some(name) = sni {
            if let Some(ctx) = self.resolve_sni(name) {
                return Some(ctx);
            }
        }
        if let Some(id) = preferred_cert_id {
            if !id.is_empty() {
                if let Some(ctx) = self.by_id.get(id) {
                    return Some(ctx);
                }
            }
        }
        self.fallback.as_ref()
    }
}

/// OpenSSL SNI callback: switches `SSL`'s `SSL_CTX` dynamically when ClientHello SNI matches.
unsafe extern "C" fn sni_servername_cb(
    ssl: *mut SSL,
    _ad: *mut c_int,
    arg: *mut c_void,
) -> c_int {
    if ssl.is_null() || arg.is_null() {
        return SSL_TLSEXT_ERR_NOACK;
    }
    let lookup = &*(arg as *const CertLookup);
    let name_ptr = (lookup.api.ssl_get_servername)(ssl, TLSEXT_NAMETYPE_HOST_NAME);
    if name_ptr.is_null() {
        return SSL_TLSEXT_ERR_NOACK;
    }
    let Ok(name) = CStr::from_ptr(name_ptr).to_str() else {
        return SSL_TLSEXT_ERR_NOACK;
    };
    if let Some(target) = lookup.resolve_sni(name) {
        let _ = (lookup.api.ssl_set_ssl_ctx)(ssl, target.raw);
        SSL_TLSEXT_ERR_OK
    } else {
        SSL_TLSEXT_ERR_NOACK
    }
}

/// Immutable snapshot of loaded certificates. Held via `Arc` by every active `TlsStream` so
/// `SIGHUP` hot-reloads never free an in-use `SSL_CTX` or `CertLookup`.
pub struct CertStoreInner {
    lookup: Option<Box<CertLookup>>,
    loaded_ids: Vec<String>,
    errors: Vec<String>,
}

unsafe impl Send for CertStoreInner {}
unsafe impl Sync for CertStoreInner {}

impl Drop for CertStoreInner {
    fn drop(&mut self) {
        // Detach SNI callback pointers from every SSL_CTX before dropping `lookup`.
        if let Some(ref lookup) = self.lookup {
            if let Some(cb_ctrl) = lookup.api.ssl_ctx_callback_ctrl {
                for ctx in lookup.by_id.values() {
                    unsafe {
                        let _ = cb_ctrl(ctx.raw, SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, None);
                        let _ = (lookup.api.ssl_ctx_ctrl)(
                            ctx.raw,
                            SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG,
                            0,
                            ptr::null_mut(),
                        );
                    }
                }
            }
        }
    }
}

/// Hot-reloadable SNI certificate store. Wrap in `Arc<RwLock<CertStore>>` for atomic `SIGHUP` reload.
pub struct CertStore {
    inner: Arc<CertStoreInner>,
}

impl Default for CertStore {
    fn default() -> Self {
        Self::empty()
    }
}

impl CertStore {
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(CertStoreInner {
                lookup: None,
                loaded_ids: Vec::new(),
                errors: Vec::new(),
            }),
        }
    }

    /// Build a new `CertStore` from `<sysroot><certs_dir>/<id>/{fullchain.pem,privkey.pem}`
    /// indexed by exact domain, `*.wildcard`, and `cert_id`.
    pub fn load_from_config(cfg: &GateConfig, sysroot: Option<&Path>) -> Self {
        let certs_root = resolve_sysroot_path(sysroot, &cfg.global.certs_dir);
        Self::load_from_dir(cfg, &certs_root)
    }

    /// Load certificates from an explicit directory path (useful in tests and custom layouts).
    pub fn load_from_dir(cfg: &GateConfig, certs_dir: &Path) -> Self {
        let Some(api) = ssl_api() else {
            return Self {
                inner: Arc::new(CertStoreInner {
                    lookup: None,
                    loaded_ids: Vec::new(),
                    errors: vec!["libssl unavailable".to_string()],
                }),
            };
        };

        let mut cert_ids: BTreeSet<String> = BTreeSet::new();
        for a in &cfg.acme {
            if !a.id.is_empty() {
                cert_ids.insert(a.id.clone());
            }
        }
        for l in &cfg.listeners {
            if !l.tls_cert_id.is_empty() {
                cert_ids.insert(l.tls_cert_id.clone());
            }
        }
        for s in &cfg.sites {
            if !s.tls_cert_id.is_empty() {
                cert_ids.insert(s.tls_cert_id.clone());
            }
        }

        let mut by_id: BTreeMap<String, Arc<OwnedSslCtx>> = BTreeMap::new();
        let mut errors: Vec<String> = Vec::new();
        let mut fallback: Option<Arc<OwnedSslCtx>> = None;

        for id in &cert_ids {
            if !is_safe_cert_id(id) {
                errors.push(format!("rejected unsafe cert_id '{id}'"));
                continue;
            }
            let dir = certs_dir.join(id);
            let fullchain = dir.join("fullchain.pem");
            let privkey = dir.join("privkey.pem");
            if !fullchain.is_file() || !privkey.is_file() {
                continue;
            }
            match OwnedSslCtx::from_pem_pair(api, &fullchain, &privkey) {
                Ok(ctx) => {
                    let arc = Arc::new(ctx);
                    if fallback.is_none() {
                        fallback = Some(arc.clone());
                    }
                    by_id.insert(id.clone(), arc);
                }
                Err(e) => errors.push(format!("cert '{id}': {e}")),
            }
        }

        let mut exact: BTreeMap<String, Arc<OwnedSslCtx>> = BTreeMap::new();
        let mut wildcards_map: BTreeMap<String, Arc<OwnedSslCtx>> = BTreeMap::new();

        // Index domains from ACME configs first.
        for a in &cfg.acme {
            if let Some(ctx) = by_id.get(&a.id) {
                index_domains(&a.domains, ctx, &mut exact, &mut wildcards_map);
            }
        }
        // Site-explicit `tls_cert_id` takes precedence for that site's domains.
        for s in &cfg.sites {
            if s.enabled && !s.tls_cert_id.is_empty() {
                if let Some(ctx) = by_id.get(&s.tls_cert_id) {
                    index_domains(&s.domains, ctx, &mut exact, &mut wildcards_map);
                }
            }
        }

        let mut wildcards: Vec<(String, Arc<OwnedSslCtx>)> = wildcards_map.into_iter().collect();
        wildcards.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

        let loaded_ids: Vec<String> = by_id.keys().cloned().collect();
        let lookup = Box::new(CertLookup {
            api,
            by_id,
            exact,
            wildcards,
            fallback,
        });

        // Wire OpenSSL SNI callback to `lookup` on every loaded SSL_CTX so even handshakes without
        // prior MSG_PEEK get seamless dynamic SNI switching.
        let lookup_ptr = (&*lookup as *const CertLookup) as *mut c_void;
        if let Some(cb_ctrl) = api.ssl_ctx_callback_ctrl {
            let cb_fn: unsafe extern "C" fn() = unsafe {
                std::mem::transmute::<
                    unsafe extern "C" fn(*mut SSL, *mut c_int, *mut c_void) -> c_int,
                    unsafe extern "C" fn(),
                >(sni_servername_cb)
            };
            for ctx in lookup.by_id.values() {
                unsafe {
                    let _ = cb_ctrl(ctx.raw, SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, Some(cb_fn));
                    let _ = (api.ssl_ctx_ctrl)(
                        ctx.raw,
                        SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG,
                        0,
                        lookup_ptr,
                    );
                }
            }
        }

        Self {
            inner: Arc::new(CertStoreInner {
                lookup: Some(lookup),
                loaded_ids,
                errors,
            }),
        }
    }

    pub fn loaded_cert_count(&self) -> usize {
        self.inner.loaded_ids.len()
    }

    pub fn loaded_ids(&self) -> &[String] {
        &self.inner.loaded_ids
    }

    pub fn load_errors(&self) -> &[String] {
        &self.inner.errors
    }

    pub fn has_cert_for_sni(&self, sni: &str) -> bool {
        self.inner
            .lookup
            .as_ref()
            .and_then(|l| l.resolve_sni(sni))
            .is_some()
    }

    pub fn snapshot(&self) -> Arc<CertStoreInner> {
        self.inner.clone()
    }

    /// Atomically replace the underlying store contents (for `SIGHUP` hot-reload).
    pub fn replace_from(&mut self, other: CertStore) {
        self.inner = other.inner;
    }
}

fn is_safe_cert_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn index_domains(
    domains: &[String],
    ctx: &Arc<OwnedSslCtx>,
    exact: &mut BTreeMap<String, Arc<OwnedSslCtx>>,
    wildcards: &mut BTreeMap<String, Arc<OwnedSslCtx>>,
) {
    for raw in domains {
        let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() || d == "*" {
            continue;
        }
        if let Some(rest) = d.strip_prefix("*.") {
            if !rest.is_empty() {
                wildcards.insert(format!(".{rest}"), ctx.clone());
            }
        } else {
            exact.insert(d, ctx.clone());
        }
    }
}

/// Safe `Read`/`Write` wrapper around OpenSSL `*mut SSL` that preserves ownership of the
/// underlying `TcpStream` so the file descriptor is closed exactly once.
pub struct TlsStream {
    api: &'static SslApi,
    ssl: *mut SSL,
    // Declared AFTER `ssl` (which is freed in `Drop::drop`) so fd closes after `SSL_free`,
    // and `_store_guard` drops LAST so `SSL_CTX` stays alive longer than `SSL`.
    stream: TcpStream,
    _store_guard: Arc<CertStoreInner>,
}

unsafe impl Send for TlsStream {}

impl TlsStream {
    /// Perform a server-side TLS 1.2/1.3 handshake using a shared `RwLock<CertStore>`
    /// with the default bounded handshake timeout (`DEFAULT_HANDSHAKE_TIMEOUT`).
    pub fn accept(
        store: &Arc<RwLock<CertStore>>,
        stream: TcpStream,
        preferred_cert_id: Option<&str>,
        peeked_sni: Option<&str>,
    ) -> io::Result<Self> {
        Self::accept_with_timeout(
            store,
            stream,
            preferred_cert_id,
            peeked_sni,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
    }

    /// Perform a server-side TLS 1.2/1.3 handshake with an explicit bounded total deadline.
    pub fn accept_with_timeout(
        store: &Arc<RwLock<CertStore>>,
        stream: TcpStream,
        preferred_cert_id: Option<&str>,
        peeked_sni: Option<&str>,
        handshake_timeout: Duration,
    ) -> io::Result<Self> {
        let guard = store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot();
        Self::accept_with_snapshot_timeout(
            guard,
            stream,
            preferred_cert_id,
            peeked_sni,
            handshake_timeout,
        )
    }

    pub fn accept_with_snapshot(
        snapshot: Arc<CertStoreInner>,
        stream: TcpStream,
        preferred_cert_id: Option<&str>,
        peeked_sni: Option<&str>,
    ) -> io::Result<Self> {
        Self::accept_with_snapshot_timeout(
            snapshot,
            stream,
            preferred_cert_id,
            peeked_sni,
            DEFAULT_HANDSHAKE_TIMEOUT,
        )
    }

    pub fn accept_with_snapshot_timeout(
        snapshot: Arc<CertStoreInner>,
        stream: TcpStream,
        preferred_cert_id: Option<&str>,
        peeked_sni: Option<&str>,
        handshake_timeout: Duration,
    ) -> io::Result<Self> {
        let lookup = snapshot.lookup.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "TLS unavailable: libssl.so.3 not loaded",
            )
        })?;
        let ctx = lookup.select(preferred_cert_id, peeked_sni).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no TLS certificate loaded in CertStore",
            )
        })?;
        let api = lookup.api;

        // Enforce bounded socket timeouts BEFORE `SSL_accept` so a stalled pre-WAF peer
        // can never hold a connection slot indefinitely.
        let _ = stream.set_read_timeout(Some(handshake_timeout));
        let _ = stream.set_write_timeout(Some(handshake_timeout));
        let fd = stream.as_raw_fd();

        let ssl = unsafe { (api.ssl_new)(ctx.raw) };
        if ssl.is_null() {
            return Err(io::Error::new(io::ErrorKind::Other, "SSL_new failed"));
        }

        let mut tls = Self {
            api,
            ssl,
            stream,
            _store_guard: snapshot,
        };

        let ok_fd = unsafe { (api.ssl_set_fd)(tls.ssl, fd) };
        if ok_fd != 1 {
            unsafe {
                (api.ssl_free)(tls.ssl);
            }
            tls.ssl = ptr::null_mut();
            return Err(io::Error::new(io::ErrorKind::Other, "SSL_set_fd failed"));
        }

        // Drive `SSL_accept` non-blocking under a strict monotonic total deadline so both
        // stalled partial ClientHellos AND slow 1-byte trickle attacks time out cleanly.
        let _ = tls.stream.set_nonblocking(true);
        let timeout_ms = handshake_timeout.as_millis().min(u64::MAX as u128) as u64;
        let deadline = monotonic_ms().saturating_add(timeout_ms.max(1));

        loop {
            let rc = unsafe { (api.ssl_accept)(tls.ssl) };
            if rc == 1 {
                break;
            }
            let err = unsafe { (api.ssl_get_error)(tls.ssl, rc) };
            let events = match err {
                SSL_ERROR_WANT_READ => POLLIN,
                SSL_ERROR_WANT_WRITE => libc_ffi::POLLOUT,
                _ => {
                    unsafe {
                        (api.ssl_free)(tls.ssl);
                    }
                    tls.ssl = ptr::null_mut();
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("SSL_accept failed (ssl_error={err})"),
                    ));
                }
            };

            let now = monotonic_ms();
            if now >= deadline {
                unsafe {
                    (api.ssl_free)(tls.ssl);
                }
                tls.ssl = ptr::null_mut();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "SSL_accept timed out",
                ));
            }
            let rem = deadline.saturating_sub(now).min(i32::MAX as u64) as c_int;
            let mut pfd = pollfd {
                fd,
                events,
                revents: 0,
            };
            let prc = unsafe { poll(&mut pfd, 1, rem) };
            if prc == 0 {
                unsafe {
                    (api.ssl_free)(tls.ssl);
                }
                tls.ssl = ptr::null_mut();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "SSL_accept timed out",
                ));
            }
            if prc < 0 {
                let os = io::Error::last_os_error();
                if os.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                unsafe {
                    (api.ssl_free)(tls.ssl);
                }
                tls.ssl = ptr::null_mut();
                return Err(os);
            }
        }

        let _ = tls.stream.set_nonblocking(false);
        let _ = tls.stream.set_read_timeout(Some(handshake_timeout));
        let _ = tls.stream.set_write_timeout(Some(handshake_timeout));
        Ok(tls)
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(dur)
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(dur)
    }

    pub fn negotiated_sni(&self) -> Option<String> {
        if self.ssl.is_null() {
            return None;
        }
        unsafe {
            let p = (self.api.ssl_get_servername)(self.ssl, TLSEXT_NAMETYPE_HOST_NAME);
            if p.is_null() {
                None
            } else {
                CStr::from_ptr(p).to_str().ok().map(|s| s.to_ascii_lowercase())
            }
        }
    }

    pub fn shutdown_write(&mut self) {
        if !self.ssl.is_null() {
            unsafe {
                let _ = (self.api.ssl_shutdown)(self.ssl);
            }
        }
        let _ = self.stream.shutdown(Shutdown::Write);
    }

    /// Single-thread full-duplex relay between this `TlsStream` and a raw upstream `TcpStream`
    /// (e.g., for WSS / WebSocket upgrades). Keeps all `*mut SSL` calls strictly on one thread.
    pub fn relay_with_tcp(
        &mut self,
        mut upstream: TcpStream,
        initial_to_client: &[u8],
        idle_timeout: Duration,
        on_bytes: &dyn Fn(u64, u64),
    ) -> io::Result<(u64, u64)> {
        let mut rx_total: u64 = 0;
        let mut tx_total: u64 = 0;

        if !initial_to_client.is_empty() {
            self.write_all(initial_to_client)?;
            tx_total = tx_total.saturating_add(initial_to_client.len() as u64);
            on_bytes(0, initial_to_client.len() as u64);
        }

        let _ = self.stream.set_nonblocking(true);
        let _ = upstream.set_nonblocking(true);

        let tls_fd = self.stream.as_raw_fd();
        let up_fd = upstream.as_raw_fd();
        let mut client_eof = false;
        let mut upstream_eof = false;
        let mut last_activity_ms = monotonic_ms();
        let idle_ms = idle_timeout.as_millis().min(u64::MAX as u128) as u64;
        let mut buf = [0u8; 8192];

        while !(client_eof && upstream_eof) {
            // Drain any buffered decrypted bytes already inside OpenSSL before polling.
            let ssl_has_pending = !client_eof
                && self
                    .api
                    .ssl_pending
                    .map(|f| unsafe { f(self.ssl) > 0 })
                    .unwrap_or(false);

            let mut fds = [
                pollfd {
                    fd: if client_eof { -1 } else { tls_fd },
                    events: POLLIN,
                    revents: 0,
                },
                pollfd {
                    fd: if upstream_eof { -1 } else { up_fd },
                    events: POLLIN,
                    revents: 0,
                },
            ];

            if !ssl_has_pending {
                let prc = unsafe { poll(fds.as_mut_ptr(), 2, 250) };
                if prc < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if prc == 0 {
                    if monotonic_ms().saturating_sub(last_activity_ms) >= idle_ms {
                        break;
                    }
                    continue;
                }
            }

            if !client_eof && (ssl_has_pending || (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0)
            {
                loop {
                    match self.read(&mut buf) {
                        Ok(0) => {
                            client_eof = true;
                            let _ = upstream.shutdown(Shutdown::Write);
                            break;
                        }
                        Ok(n) => {
                            last_activity_ms = monotonic_ms();
                            if write_all_nonblocking(&mut upstream, &buf[..n], Duration::from_secs(10))
                                .is_err()
                            {
                                client_eof = true;
                                upstream_eof = true;
                                break;
                            }
                            rx_total = rx_total.saturating_add(n as u64);
                            on_bytes(n as u64, 0);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            client_eof = true;
                            let _ = upstream.shutdown(Shutdown::Write);
                            break;
                        }
                    }
                }
            }

            if !upstream_eof && (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                loop {
                    match upstream.read(&mut buf) {
                        Ok(0) => {
                            upstream_eof = true;
                            self.shutdown_write();
                            break;
                        }
                        Ok(n) => {
                            last_activity_ms = monotonic_ms();
                            if self
                                .write_all_nonblocking(&buf[..n], Duration::from_secs(10))
                                .is_err()
                            {
                                client_eof = true;
                                upstream_eof = true;
                                break;
                            }
                            tx_total = tx_total.saturating_add(n as u64);
                            on_bytes(0, n as u64);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            upstream_eof = true;
                            self.shutdown_write();
                            break;
                        }
                    }
                }
            }
        }

        let _ = self.stream.set_nonblocking(false);
        Ok((rx_total, tx_total))
    }

    fn write_all_nonblocking(&mut self, data: &[u8], timeout: Duration) -> io::Result<()> {
        let mut off = 0;
        let deadline = monotonic_ms().saturating_add(timeout.as_millis() as u64);
        while off < data.len() {
            match self.write(&data[off..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tls write returned 0",
                    ));
                }
                Ok(n) => off += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if monotonic_ms() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "tls write timeout",
                        ));
                    }
                    let mut pfd = pollfd {
                        fd: self.stream.as_raw_fd(),
                        events: libc_ffi::POLLOUT | POLLIN,
                        revents: 0,
                    };
                    let _ = unsafe { poll(&mut pfd, 1, 50) };
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn write_all_nonblocking(stream: &mut TcpStream, data: &[u8], timeout: Duration) -> io::Result<()> {
    let mut off = 0;
    let deadline = monotonic_ms().saturating_add(timeout.as_millis() as u64);
    while off < data.len() {
        match stream.write(&data[off..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "upstream write returned 0",
                ));
            }
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if monotonic_ms() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream write timeout",
                    ));
                }
                let mut pfd = pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc_ffi::POLLOUT,
                    revents: 0,
                };
                let _ = unsafe { poll(&mut pfd, 1, 50) };
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ssl.is_null() {
            return Ok(0);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(c_int::MAX as usize) as c_int;
        loop {
            let ret = unsafe { (self.api.ssl_read)(self.ssl, buf.as_mut_ptr() as *mut c_void, len) };
            if ret > 0 {
                return Ok(ret as usize);
            }
            let err = unsafe { (self.api.ssl_get_error)(self.ssl, ret) };
            match err {
                SSL_ERROR_ZERO_RETURN | SSL_ERROR_NONE => return Ok(0),
                SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "SSL_read would block",
                    ));
                }
                SSL_ERROR_SYSCALL => {
                    let os = io::Error::last_os_error();
                    if os.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if ret == 0 && os.raw_os_error() == Some(0) {
                        return Ok(0);
                    }
                    return Err(os);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("SSL_read error {err}"),
                    ));
                }
            }
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.ssl.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS session closed",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(c_int::MAX as usize) as c_int;
        loop {
            let ret =
                unsafe { (self.api.ssl_write)(self.ssl, buf.as_ptr() as *const c_void, len) };
            if ret > 0 {
                return Ok(ret as usize);
            }
            let err = unsafe { (self.api.ssl_get_error)(self.ssl, ret) };
            match err {
                SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "SSL_write would block",
                    ));
                }
                SSL_ERROR_ZERO_RETURN => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS peer closed",
                    ));
                }
                SSL_ERROR_SYSCALL => {
                    let os = io::Error::last_os_error();
                    if os.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(os);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        format!("SSL_write error {err}"),
                    ));
                }
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        if !self.ssl.is_null() {
            unsafe {
                let _ = (self.api.ssl_shutdown)(self.ssl);
                (self.api.ssl_free)(self.ssl);
            }
            self.ssl = ptr::null_mut();
        }
    }
}

const CERT_EXPIRY_CACHE_TTL_MS: u64 = 60_000;
const CERT_EXPIRY_CACHE_MAX: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
struct CertFileStamp {
    modified: SystemTime,
    size: u64,
}

/// Cache `openssl x509` expiry reads keyed by path + file metadata so repeated
/// GETs (including 8s SSE topology sampling) do not spawn up to 5s per cert.
static CERT_EXPIRY_CACHE: OnceLock<Mutex<BTreeMap<PathBuf, (CertFileStamp, u64, Option<u64>)>>> =
    OnceLock::new();

pub fn read_cert_expiry_epoch(cert_path: &Path) -> Option<u64> {
    let Ok(meta) = cert_path.metadata() else {
        return None;
    };
    if !meta.is_file() {
        return None;
    }
    let Ok(modified) = meta.modified() else {
        return read_cert_expiry_epoch_uncached(cert_path);
    };
    let stamp = CertFileStamp {
        modified,
        size: meta.len(),
    };
    let now = monotonic_ms();
    let cache = CERT_EXPIRY_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((prev_stamp, fetched_ms, cached)) = guard.get(cert_path) {
            if *prev_stamp == stamp
                && now.saturating_sub(*fetched_ms) < CERT_EXPIRY_CACHE_TTL_MS
            {
                return *cached;
            }
        }
        if guard.len() >= CERT_EXPIRY_CACHE_MAX {
            guard.clear();
        }
    }
    let parsed = read_cert_expiry_epoch_uncached(cert_path);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(cert_path.to_path_buf(), (stamp, monotonic_ms(), parsed));
    }
    parsed
}

/// Parse certificate expiry timestamp (`notAfter=...`) using `openssl x509 -noout -enddate -in <path>`
/// without spawning a shell and with a bounded 5-second wait.
fn read_cert_expiry_epoch_uncached(cert_path: &Path) -> Option<u64> {
    let mut child = Command::new("openssl")
        .args(["x509", "-noout", "-enddate", "-in"])
        .arg(cert_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = monotonic_ms().saturating_add(5_000);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let mut limited = stdout.by_ref().take(4096);
                    let _ = limited.read_to_string(&mut out);
                }
                return parse_openssl_enddate(&out);
            }
            Ok(None) => {
                if monotonic_ms() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Parse `notAfter=Dec 31 23:59:59 2026 GMT` into Unix epoch seconds (UTC).
pub fn parse_openssl_enddate(raw: &str) -> Option<u64> {
    let line = raw
        .lines()
        .find_map(|l| l.trim().strip_prefix("notAfter="))?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    let month: u32 = match parts[0] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let day: u32 = parts[1].parse().ok()?;
    if !(1..=31).contains(&day) {
        return None;
    }
    let mut hms = parts[2].split(':');
    let hour: u64 = hms.next()?.parse().ok()?;
    let min: u64 = hms.next()?.parse().ok()?;
    let sec: u64 = hms.next()?.parse().ok()?;
    if hms.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let year: i64 = parts[3].parse().ok()?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    if let Some(tz) = parts.get(4) {
        if !tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC") {
            return None;
        }
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let epoch = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    Some(epoch)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AcmeConfig;
    use std::fs;
    use std::net::TcpListener;
    use std::path::PathBuf;

    #[test]
    fn parses_openssl_not_after_dates() {
        assert_eq!(
            parse_openssl_enddate("notAfter=Jan  1 00:00:00 1970 GMT\n"),
            Some(0)
        );
        assert_eq!(
            parse_openssl_enddate("notAfter=Dec 31 23:59:59 2026 GMT\n"),
            Some(1_798_761_599)
        );
        assert_eq!(
            parse_openssl_enddate("notAfter=Feb 29 12:30:00 2028 GMT"),
            Some(1_835_440_200)
        );
        assert_eq!(parse_openssl_enddate("garbage"), None);
    }

    #[test]
    fn probe_capabilities_runs_cleanly_without_panicking() {
        let caps = probe_tls_capabilities();
        if caps.ktls_supported {
            assert!(caps.libssl_available);
        }
    }

    #[test]
    fn cert_store_loads_and_terminates_tls_when_libssl_present() {
        let caps = probe_tls_capabilities();
        if !caps.libssl_available {
            return;
        }
        let dir = PathBuf::from(format!(
            "/tmp/fg-tls-test-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        let cert_dir = dir.join("testcert");
        fs::create_dir_all(&cert_dir).unwrap();
        let chain = cert_dir.join("fullchain.pem");
        let key = cert_dir.join("privkey.pem");

        let gen = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "30",
                "-subj",
                "/CN=test.ferro.local",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&chain)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let Ok(st) = gen else {
            let _ = fs::remove_dir_all(&dir);
            return;
        };
        if !st.success() {
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        // Verify read_cert_expiry_epoch parses real openssl output.
        let exp = read_cert_expiry_epoch(&chain).expect("expiry epoch should parse");
        assert!(exp > 1_700_000_000);

        let mut cfg = GateConfig::default();
        cfg.acme.push(AcmeConfig {
            id: "testcert".to_string(),
            domains: vec![
                "test.ferro.local".to_string(),
                "*.wild.ferro.local".to_string(),
            ],
            ..AcmeConfig::default()
        });
        let store = Arc::new(RwLock::new(CertStore::load_from_dir(&cfg, &dir)));
        {
            let guard = store.read().unwrap();
            assert_eq!(guard.loaded_cert_count(), 1);
            assert!(guard.has_cert_for_sni("test.ferro.local"));
            assert!(guard.has_cert_for_sni("api.wild.ferro.local"));
            assert!(!guard.has_cert_for_sni("wild.ferro.local"));
        }

        // End-to-end TLS handshake using openssl s_client against TlsStream!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let store_bg = store.clone();
        let srv = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut tls =
                TlsStream::accept(&store_bg, sock, Some("testcert"), Some("test.ferro.local"))
                    .expect("TLS accept should succeed");
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"PING\n");
            tls.write_all(b"PONG\n").unwrap();
        });

        let mut cli = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-servername",
                "test.ferro.local",
                "-quiet",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = cli.stdin.take() {
            let _ = stdin.write_all(b"PING\n");
        }
        let out = cli.wait_with_output().unwrap();
        srv.join().unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("PONG"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dynamic_sni_callback_switches_cert_ctx_without_peeked_sni() {
        let caps = probe_tls_capabilities();
        if !caps.libssl_available {
            return;
        }
        let dir = PathBuf::from(format!(
            "/tmp/fg-sni-cb-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        for (id, cn) in [("cert_a", "a.ferro.local"), ("cert_b", "b.ferro.local")] {
            let sub = dir.join(id);
            fs::create_dir_all(&sub).unwrap();
            let st = Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-days",
                    "10",
                    "-subj",
                    &format!("/CN={cn}"),
                    "-keyout",
                ])
                .arg(sub.join("privkey.pem"))
                .arg("-out")
                .arg(sub.join("fullchain.pem"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if !st.map(|s| s.success()).unwrap_or(false) {
                let _ = fs::remove_dir_all(&dir);
                return;
            }
        }

        let mut cfg = GateConfig::default();
        cfg.acme.push(AcmeConfig {
            id: "cert_a".to_string(),
            domains: vec!["a.ferro.local".to_string()],
            ..AcmeConfig::default()
        });
        cfg.acme.push(AcmeConfig {
            id: "cert_b".to_string(),
            domains: vec!["*.b.ferro.local".to_string()],
            ..AcmeConfig::default()
        });

        let store = Arc::new(RwLock::new(CertStore::load_from_dir(&cfg, &dir)));
        assert_eq!(store.read().unwrap().loaded_cert_count(), 2);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let store_bg = store.clone();
        let srv = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            // Start from `cert_a` with peeked_sni = None; OpenSSL SNI callback must switch to `cert_b`!
            let mut tls = TlsStream::accept(&store_bg, sock, Some("cert_a"), None)
                .expect("TLS accept should succeed via SNI callback");
            assert_eq!(tls.negotiated_sni().as_deref(), Some("app.b.ferro.local"));
            let _ = tls.write_all(b"OK_B\n");
        });

        let mut cli = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-servername",
                "app.b.ferro.local",
                "-showcerts",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(cli.stdin.take());
        let out = cli.wait_with_output().unwrap();
        srv.join().unwrap();
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains("b.ferro.local"),
            "expected cert_b CN in handshake output, got:\n{combined}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stalled_partial_client_hello_times_out_cleanly() {
        let caps = probe_tls_capabilities();
        if !caps.libssl_available {
            return;
        }
        let dir = PathBuf::from(format!(
            "/tmp/fg-tls-stall-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        let sub = dir.join("stallcert");
        fs::create_dir_all(&sub).unwrap();
        let st = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "10",
                "-subj",
                "/CN=stall.ferro.local",
                "-keyout",
            ])
            .arg(sub.join("privkey.pem"))
            .arg("-out")
            .arg(sub.join("fullchain.pem"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !st.map(|s| s.success()).unwrap_or(false) {
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let mut cfg = GateConfig::default();
        cfg.acme.push(AcmeConfig {
            id: "stallcert".to_string(),
            domains: vec!["stall.ferro.local".to_string()],
            ..AcmeConfig::default()
        });
        let store = Arc::new(RwLock::new(CertStore::load_from_dir(&cfg, &dir)));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Client sends only a 9-byte partial ClientHello header and stalls forever.
        let cli_th = thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let partial_hello = [0x16u8, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFC];
            let _ = c.write_all(&partial_hello);
            // Hold socket open longer than the handshake timeout.
            thread::sleep(Duration::from_millis(800));
        });

        let (sock, _) = listener.accept().unwrap();
        let start = monotonic_ms();
        let res = TlsStream::accept_with_timeout(
            &store,
            sock,
            Some("stallcert"),
            None,
            Duration::from_millis(250),
        );
        let elapsed = monotonic_ms().saturating_sub(start);
        assert!(res.is_err(), "stalled 9-byte partial ClientHello must fail");
        let err = res.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            elapsed < 1500,
            "handshake timeout took too long: {elapsed}ms"
        );

        cli_th.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cert_expiry_cache_invalidates_when_cert_file_changes() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-cert-expiry-cache-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("fullchain.pem");
        fs::write(&cert, b"not-a-cert").unwrap();

        assert_eq!(read_cert_expiry_epoch(&cert), None);
        let cache = CERT_EXPIRY_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
        {
            let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.get(&cert).expect("first read must populate cache");
            assert_eq!(entry.0.size, 10);
            assert_eq!(entry.2, None);
        }

        // A renewed cert with changed content/size must invalidate the cached result.
        fs::write(&cert, b"not-a-cert-but-longer").unwrap();
        assert_eq!(read_cert_expiry_epoch(&cert), None);
        {
            let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(guard.get(&cert).unwrap().0.size, 21);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
