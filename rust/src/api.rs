//! The zero-knowledge HTTP API: route-for-route the same as the Python server
//! (crypthaven_server.py, VaultGalleryHandler), so the same browser client and
//! the same end-to-end tests run against either.

use crate::assets::Assets;
use crate::platform::{atomic_write, free_disk_bytes, request_shutdown, retry_sharing};
use crate::tls::{ConnectionInfo, HYBRID_GROUP, Policy};
use crate::util::{ct_eq, is_hex64, now_secs, token_hex};
use crate::vault::{MAX_INDEX_BYTES, RewriteState, Vault, canonical_envelope, require_v3, validate_id};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

pub const INACTIVITY_TIMEOUT_SECONDS: f64 = 900.0;
pub const SESSION_ABSOLUTE_TIMEOUT_SECONDS: f64 = 8.0 * 3600.0;
pub const MAX_ACTIVE_SESSIONS: usize = 64;
pub const MAX_LOGIN_BODY_BYTES: usize = 16 * 1024;
pub const MAX_REQUEST_METADATA_BYTES: usize = 1024 * 1024;
pub const MAX_BULK_IDS: usize = 20_000;
pub const MIN_PASSWORD_LENGTH: u32 = 12;
const REWRITE_IDLE_TIMEOUT_SECONDS: f64 = 600.0;
const SNAPSHOT_REASONS: [&str; 4] = ["integrity", "folder-delete", "bulk-delete", "repair"];

pub const PAGE_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; \
img-src 'self' blob:; media-src 'self' blob:; connect-src 'self'; font-src 'self'; manifest-src 'self'; \
base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";

pub struct Settings {
    pub version: String,
    pub allow_downloads: bool,
    pub enable_shutdown: bool,
    pub max_upload_bytes: usize,
    pub allowed_hosts: HashSet<String>,
}

struct Session {
    csrf: String,
    created: f64,
    last_seen: f64,
}

#[derive(Default)]
struct Scan {
    generation: u64,
    result: Option<Value>,
}

pub struct App {
    pub vault: Vault,
    pub assets: Assets,
    pub policy: Policy,
    pub settings: Settings,
    sessions: Mutex<(HashMap<String, Session>, f64)>,
    failed: Mutex<HashMap<IpAddr, (u32, f64)>>,
    /// Serializes every mutation (and owns the rewrite state), like VAULT_OPERATION_LOCK.
    op: Mutex<RewriteState>,
    scan: (Mutex<Scan>, Condvar),
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub client_ip: IpAddr,
    pub tls: ConnectionInfo,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    pub close: bool,
}

fn security_headers() -> Vec<(&'static str, String)> {
    vec![
        ("X-Content-Type-Options", "nosniff".into()),
        ("X-Frame-Options", "DENY".into()),
        ("X-XSS-Protection", "0".into()),
        ("Referrer-Policy", "no-referrer".into()),
        ("Content-Security-Policy", PAGE_CSP.into()),
        ("Cross-Origin-Opener-Policy", "same-origin".into()),
        ("Cross-Origin-Resource-Policy", "same-origin".into()),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()".into()),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains".into()),
    ]
}

impl Response {
    pub fn json(status: u16, value: Value) -> Self {
        let mut headers = security_headers();
        headers.push(("Content-Type", "application/json".into()));
        headers.push(("Cache-Control", "no-store".into()));
        Response { status, headers, body: serde_json::to_vec(&value).unwrap(), close: false }
    }
    pub fn status(status: u16) -> Self {
        let mut headers = security_headers();
        headers.push(("Cache-Control", "no-store".into()));
        Response { status, headers, body: Vec::new(), close: false }
    }
    fn bytes(data: Vec<u8>, extra: Option<(&'static str, String)>) -> Self {
        let mut headers = security_headers();
        headers.extend([
            ("Content-Type", "application/octet-stream".into()),
            ("Accept-Ranges", "bytes".into()),
            ("Cache-Control", "private, no-store".into()),
            ("Content-Disposition", "inline".into()),
        ]);
        headers.extend(extra);
        Response { status: 200, headers, body: data, close: false }
    }
    fn closing(mut self) -> Self {
        self.close = true;
        self
    }
    fn with_cookies(mut self, cookies: [String; 2]) -> Self {
        for c in cookies {
            self.headers.push(("Set-Cookie", c));
        }
        self
    }
}

/// A handler error: 400 for bad input, 403 for a refused action.
struct Fail(u16, String);
impl From<String> for Fail {
    fn from(e: String) -> Self {
        Fail(400, e)
    }
}
type Out = Result<Response, Fail>;

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn cookie(headers: &HashMap<String, String>, name: &str) -> Option<String> {
    headers.get("cookie")?.split(';').find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

/// Host header values this server answers to (DNS-rebinding defence).
pub fn host_allowed(settings: &Settings, headers: &HashMap<String, String>) -> bool {
    let Some(raw) = headers.get("host") else { return true };
    let mut host = raw.trim().to_ascii_lowercase();
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            host = host[1..end].to_string();
        }
    } else if host.matches(':').count() == 1 {
        host = host.split(':').next().unwrap_or_default().to_string();
    }
    settings.allowed_hosts.contains(&host)
}

/// Reject cross-site state changes (including first-run vault creation).
pub fn same_origin(headers: &HashMap<String, String>) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return matches!(site.trim().to_ascii_lowercase().as_str(), "same-origin" | "none");
    }
    let host = headers.get("host").map(|h| h.trim().to_ascii_lowercase()).unwrap_or_default();
    if let Some(origin) = headers.get("origin") {
        return !host.is_empty() && origin.trim().to_ascii_lowercase() == format!("https://{host}");
    }
    if let Some(referer) = headers.get("referer").filter(|r| !r.is_empty()) {
        let Some(rest) = referer.strip_prefix("https://") else { return false };
        let netloc = rest.split(['/', '?', '#']).next().unwrap_or_default();
        return netloc.to_ascii_lowercase() == host;
    }
    true
}

/// Largest body accepted for a path (checked against Content-Length before reading).
pub fn body_limit(settings: &Settings, path: &str) -> usize {
    if path == "/login" {
        MAX_LOGIN_BODY_BYTES
    } else if path.starts_with("/api/vault/blob/") || (path.starts_with("/api/vault/rewrite/") && path.contains("/blob/")) {
        settings.max_upload_bytes + 64
    } else if path == "/api/vault/index" || path == "/api/vault/initialize" || path.ends_with("/commit") {
        MAX_INDEX_BYTES * 2
    } else {
        MAX_REQUEST_METADATA_BYTES
    }
}

fn json_body(body: &[u8]) -> Result<Map<String, Value>, Fail> {
    let text = if body.is_empty() { b"{}".as_slice() } else { body };
    match serde_json::from_slice::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(Fail(400, "Expected a JSON object".into())),
        Err(e) => Err(Fail(400, e.to_string())),
    }
}

fn b64_field(data: &Map<String, Value>, key: &str) -> Result<Vec<u8>, Fail> {
    let value = data.get(key).and_then(Value::as_str).ok_or_else(|| Fail(400, format!("Missing {key}")))?;
    B64.decode(value).map_err(|e| Fail(400, e.to_string()))
}

fn id_list(data: &Map<String, Value>, key: &str) -> Result<Vec<String>, Fail> {
    let values = data.get(key).cloned().unwrap_or(Value::Array(vec![]));
    let Value::Array(values) = values else { return Err(Fail(400, "Invalid identifier list".into())) };
    if values.len() > MAX_BULK_IDS {
        return Err(Fail(400, "Invalid identifier list".into()));
    }
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let s = v.as_str().ok_or_else(|| Fail(400, "Invalid encrypted file identifier".into()))?;
        out.push(validate_id(s)?.to_string());
    }
    Ok(out)
}

fn dedup(ids: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    ids.into_iter().filter(|id| seen.insert(id.clone())).collect()
}

impl App {
    pub fn new(vault: Vault, assets: Assets, policy: Policy, settings: Settings) -> Self {
        App {
            vault,
            assets,
            policy,
            settings,
            sessions: Mutex::new((HashMap::new(), now_secs())),
            failed: Mutex::new(HashMap::new()),
            op: Mutex::new(RewriteState::default()),
            scan: (Mutex::new(Scan::default()), Condvar::new()),
        }
    }

    // ── Background header scan (no key needed) ──────────────────────────
    pub fn start_scan(self: &std::sync::Arc<Self>) {
        let generation = {
            let mut s = self.scan.0.lock().unwrap();
            s.generation += 1;
            s.result = None;
            s.generation
        };
        let app = self.clone();
        std::thread::spawn(move || {
            let result = app.vault.header_scan();
            let mut s = app.scan.0.lock().unwrap();
            if s.generation == generation {
                s.result = Some(result);
                app.scan.1.notify_all();
            }
        });
    }

    fn scan_result(&self, wait: Option<Duration>) -> Option<Value> {
        let guard = self.scan.0.lock().unwrap();
        match wait {
            Some(d) => self.scan.1.wait_timeout_while(guard, d, |s| s.result.is_none()).unwrap().0.result.clone(),
            None => guard.result.clone(),
        }
    }

    // ── Sessions ─────────────────────────────────────────────────────────
    fn lock_all(&self) {
        self.sessions.lock().unwrap().0.clear();
    }

    fn session_token(req: &Request) -> String {
        cookie(&req.headers, "auth_session").or_else(|| req.headers.get("x-auth-token").cloned()).unwrap_or_default()
    }

    fn check_auth(&self, req: &Request) -> Option<String> {
        let now = now_secs();
        let mut guard = self.sessions.lock().unwrap();
        let (sessions, last_activity) = &mut *guard;
        if !sessions.is_empty() && now - *last_activity > INACTIVITY_TIMEOUT_SECONDS {
            sessions.clear();
            return None;
        }
        let token = Self::session_token(req);
        let expired = match sessions.get_mut(&token) {
            None => return None,
            Some(s) if now - s.created > SESSION_ABSOLUTE_TIMEOUT_SECONDS => true,
            Some(s) => {
                s.last_seen = now;
                false
            }
        };
        if expired {
            sessions.remove(&token);
            return None;
        }
        *last_activity = now;
        Some(token)
    }

    fn csrf_ok(&self, token: &str, req: &Request) -> bool {
        let sessions = self.sessions.lock().unwrap();
        let expected = sessions.0.get(token).map(|s| s.csrf.as_str()).unwrap_or("");
        let provided = req.headers.get("x-csrf-token").map(String::as_str).unwrap_or("");
        !expected.is_empty() && !provided.is_empty() && ct_eq(provided.as_bytes(), expected.as_bytes())
    }

    fn keep_only(&self, token: &str) {
        let mut guard = self.sessions.lock().unwrap();
        let current = guard.0.remove(token);
        guard.0.clear();
        if let Some(s) = current {
            guard.0.insert(token.to_string(), s);
        }
    }

    fn rate_limited(&self, ip: IpAddr) -> Option<u64> {
        let now = now_secs();
        let mut failed = self.failed.lock().unwrap();
        match failed.get(&ip) {
            Some(&(_, until)) if until > now => Some((until - now) as u64),
            Some(&(_, until)) if until != 0.0 => {
                failed.insert(ip, (0, 0.0));
                None
            }
            _ => None,
        }
    }

    fn record_failure(&self, ip: IpAddr) {
        let now = now_secs();
        let mut failed = self.failed.lock().unwrap();
        let entry = failed.entry(ip).or_insert((0, 0.0));
        entry.0 += 1;
        if entry.0 >= 5 {
            entry.1 = now + 900.0;
        }
    }

    fn is_loopback(req: &Request) -> bool {
        req.client_ip.is_loopback()
    }

    // ── Dispatch ─────────────────────────────────────────────────────────
    pub fn handle(self: &std::sync::Arc<Self>, req: Request) -> Response {
        let result = if req.method == "GET" || req.method == "HEAD" {
            self.get(&req)
        } else {
            let mut rewrite = self.op.lock().unwrap();
            self.post(&req, &mut rewrite)
        };
        match result {
            Ok(r) => r,
            Err(Fail(status, message)) => Response::json(status, json!({"success": false, "error": message})),
        }
    }

    fn tls_status(&self, req: &Request) -> Value {
        let status = &self.policy.status;
        let pq = req.tls.post_quantum_certificate;
        json!({
            "tls_version": req.tls.version,
            "cipher": req.tls.cipher,
            "key_exchange_group": req.tls.group,
            "hybrid_post_quantum_key_exchange": req.tls.group.as_deref() == Some(HYBRID_GROUP),
            "server_signature": req.tls.signature,
            "server_tls_mode": self.policy.mode.name(),
            "server_policy": self.policy.summary(),
            "certificate": if pq { status["pq_certificate"].clone() } else { status["certificate"].clone() },
            "post_quantum_authentication": pq,
            "server_offers_post_quantum_certificate": status["pq_authentication"].clone(),
        })
    }

    fn session_payload(&self) -> Value {
        let scan = self.scan_result(None);
        let field = |k: &str| scan.as_ref().map(|s| s[k].clone()).unwrap_or(Value::Null);
        json!({
            "version": self.settings.version,
            "state": self.vault.state(),
            "allow_downloads": self.settings.allow_downloads,
            "enable_remote_shutdown": self.settings.enable_shutdown,
            "max_upload_bytes": self.settings.max_upload_bytes,
            "idle_timeout_seconds": INACTIVITY_TIMEOUT_SECONDS as u64,
            "sealed": field("sealed"),
            "data_bytes": field("bytes"),
            "data_files": field("files"),
            "free_disk_bytes": free_disk_bytes(&self.vault.root),
            "kdf": self.vault.public_kdf(),
        })
    }

    fn get(&self, req: &Request) -> Out {
        let path = req.path.as_str();
        if let Some(asset) = self.assets.get(path) {
            if req.headers.get("if-none-match") == Some(&asset.etag) {
                return Ok(Response { status: 304, headers: vec![("ETag", asset.etag.clone())], body: vec![], close: false });
            }
            let mut headers = security_headers();
            headers.extend([("Content-Type", asset.content_type.to_string()), ("Cache-Control", "no-cache".into()),
                            ("ETag", asset.etag.clone())]);
            return Ok(Response { status: 200, headers, body: asset.body.to_vec(), close: false });
        }
        if path == "/" || path == "/login" {
            let mut headers = security_headers();
            headers.extend([("Content-Type", "text/html; charset=utf-8".to_string()), ("Cache-Control", "no-store".into())]);
            return Ok(Response { status: 200, headers, body: self.assets.page.clone(), close: false });
        }
        if path == "/api/tls_status" {
            return Ok(Response::json(200, self.tls_status(req)));
        }
        let vault = &self.vault;
        if path == "/api/vault/public" {
            let state = vault.state();
            let auth = if vault.read_auth().is_some() { "ready" } else if matches!(state, "v1" | "v2" | "v3") { "setup" } else { "none" };
            return Ok(Response::json(200, json!({"state": state, "kdf": vault.public_kdf(), "auth": auth,
                                                  "local": Self::is_loopback(req), "min_password_length": MIN_PASSWORD_LENGTH})));
        }
        if path == "/api/vault/bootstrap" {
            if !Self::is_loopback(req) || vault.read_auth().is_some() {
                return Ok(Response::json(403, json!({"error": "Not available"})));
            }
            let state = vault.state();
            let material = match state {
                "v3" => json!({"state": state, "envelope": vault.envelope_json()?}),
                "v2" => json!({"state": state, "wrapped_dek": B64.encode(std::fs::read(&vault.dek).map_err(|e| e.to_string())?)}),
                "v1" => json!({"state": state, "index": B64.encode(std::fs::read(&vault.index).map_err(|e| e.to_string())?)}),
                _ => return Ok(Response::json(404, json!({"error": "No vault to set up"}))),
            };
            return Ok(Response::json(200, material));
        }
        if self.check_auth(req).is_none() {
            return Ok(Response::json(401, json!({"error": "Unauthorized"})));
        }
        match path {
            "/api/session" => Ok(Response::json(200, self.session_payload())),
            "/api/vault/keys" => {
                let state = vault.state();
                Ok(Response::json(200, match state {
                    "v3" => json!({"state": state, "envelope": vault.envelope_json()?}),
                    "v2" => json!({"state": state, "wrapped_dek": B64.encode(std::fs::read(&vault.dek).map_err(|e| e.to_string())?)}),
                    _ => json!({"state": state}),
                }))
            }
            "/api/vault/index" => {
                let data = std::fs::read(&vault.index).map_err(|e| e.to_string())?;
                let etag = format!("\"{}\"", crate::util::sha256_hex(&data));
                Ok(Response::bytes(data, Some(("ETag", etag))))
            }
            "/api/vault/inventory" => {
                let mut inventory = vault.inventory();
                inventory["index_format"] = vault.index_marker().map(Value::from).unwrap_or(Value::Null);
                inventory["state"] = json!(vault.state());
                Ok(Response::json(200, inventory))
            }
            "/api/vault/seal" => Ok(Response::json(200, self.scan_result(Some(Duration::from_secs(30))).unwrap_or(json!({"sealed": null})))),
            _ if path.starts_with("/api/vault/blob/") => {
                let id = percent_decode(&path["/api/vault/blob/".len()..]);
                match vault.data_path(&id).ok().and_then(|p| std::fs::read(p).ok()) {
                    Some(data) => Ok(Response::bytes(data, None)),
                    None => Ok(Response::status(404)),
                }
            }
            _ => Ok(Response::status(404)),
        }
    }

    fn post(self: &std::sync::Arc<Self>, req: &Request, rewrite: &mut RewriteState) -> Out {
        let path = req.path.as_str();
        let vault = &self.vault;
        let ip = req.client_ip;

        // ── Unauthenticated, loopback-only setup ──────────────────────────
        if path == "/api/vault/initialize" {
            if !Self::is_loopback(req) || crate::vault::metadata_state(&vault.root) != "empty" {
                return Err(Fail(403, "A new vault can only be created on this computer, in an empty folder.".into()));
            }
            let data = json_body(&req.body)?;
            let envelope = canonical_envelope(data.get("envelope").unwrap_or(&Value::Null))?;
            let index = b64_field(&data, "index")?;
            require_v3(&index, "Index")?;
            let verifier = data.get("verifier").and_then(Value::as_str).unwrap_or("");
            if !is_hex64(verifier) {
                return Err(Fail(400, "Invalid verifier".into()));
            }
            std::fs::create_dir_all(&vault.data).map_err(|e| e.to_string())?;
            atomic_write(&vault.envelope, &envelope, true).map_err(|e| e.to_string())?;
            atomic_write(&vault.index, &index, true).map_err(|e| e.to_string())?;
            vault.write_auth(verifier)?;
            self.start_scan();
            return Ok(Response::json(200, json!({"success": true})));
        }
        if path == "/api/vault/bootstrap" {
            if !Self::is_loopback(req) || vault.read_auth().is_some() || !matches!(vault.state(), "v1" | "v2" | "v3") {
                return Err(Fail(403, "Sign-in setup is only available on this computer, once.".into()));
            }
            let data = json_body(&req.body)?;
            vault.write_auth(data.get("verifier").and_then(Value::as_str).unwrap_or(""))?;
            return Ok(Response::json(200, json!({"success": true})));
        }
        if path == "/login" {
            if let Some(remaining) = self.rate_limited(ip) {
                return Ok(Response::json(429, json!({"success": false,
                    "error": format!("Too many failed attempts. Locked out for {remaining} seconds.")})));
            }
            let token = json_body(&req.body).ok().and_then(|d| d.get("token").and_then(Value::as_str).map(String::from)).unwrap_or_default();
            if !vault.token_matches(&token) {
                self.record_failure(ip);
                let needs_setup = vault.read_auth().is_none() && matches!(vault.state(), "v1" | "v2" | "v3");
                let error = if needs_setup { "Open CryptHaven on this computer once to finish setup." } else { "Access denied" };
                return Ok(Response::json(401, json!({"success": false, "error": error, "needs_bootstrap": needs_setup})));
            }
            self.failed.lock().unwrap().remove(&ip);
            let (session, csrf) = (token_hex(32), token_hex(32));
            {
                let now = now_secs();
                let mut guard = self.sessions.lock().unwrap();
                let (sessions, last) = &mut *guard;
                sessions.retain(|_, s| now - s.created <= SESSION_ABSOLUTE_TIMEOUT_SECONDS);
                while sessions.len() >= MAX_ACTIVE_SESSIONS {
                    let oldest = sessions.iter().min_by(|a, b| a.1.last_seen.total_cmp(&b.1.last_seen)).map(|(k, _)| k.clone()).unwrap();
                    sessions.remove(&oldest);
                }
                sessions.insert(session.clone(), Session { csrf: csrf.clone(), created: now, last_seen: now });
                *last = now;
            }
            let max_age = SESSION_ABSOLUTE_TIMEOUT_SECONDS as u64;
            return Ok(Response::json(200, json!({"success": true})).with_cookies([
                format!("auth_session={session}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Strict"),
                format!("csrf_token={csrf}; Path=/; Max-Age={max_age}; Secure; SameSite=Strict"),
            ]));
        }

        let Some(session) = self.check_auth(req) else {
            return Ok(Response::json(401, json!({"error": "Unauthorized"})));
        };
        if !self.csrf_ok(&session, req) {
            return Ok(Response::json(403, json!({"error": "CSRF token invalid"})));
        }

        if path == "/logout" || path == "/api/vault/lock" {
            // Signs out every device. Keys only ever lived in the browsers.
            self.lock_all();
            return Ok(Response::json(200, json!({"success": true})).with_cookies([
                "auth_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict".into(),
                "csrf_token=; Path=/; Max-Age=0; Secure; SameSite=Strict".into(),
            ]));
        }

        let mut rewriting = rewrite.token.is_some();
        if rewriting && now_secs() - rewrite.touched > REWRITE_IDLE_TIMEOUT_SECONDS {
            vault.abort_rewrite(rewrite); // the browser doing the rewrite went away
            rewriting = false;
        }
        if rewriting && !path.starts_with("/api/vault/rewrite/")
            && (matches!(path, "/api/vault/index" | "/api/vault/delete" | "/api/vault/quarantine" | "/api/vault/password")
                || path.starts_with("/api/vault/blob/"))
        {
            return Ok(Response::json(409, json!({"success": false, "error": "The vault is being re-encrypted. Try again when it finishes."})));
        }
        let put = req.method == "PUT";

        if path == "/api/vault/index" && put {
            if vault.state() == "v1" {
                return Err(Fail(403, "Migrate this legacy vault before making changes.".into()));
            }
            let expected = req.headers.get("if-match").cloned().unwrap_or_default();
            if expected.is_empty() || !ct_eq(expected.as_bytes(), vault.index_etag().as_bytes()) {
                return Ok(Response::json(409, json!({"success": false, "error": "The library changed on another device.", "conflict": true})));
            }
            require_v3(&req.body, "Index")?;
            atomic_write(&vault.index, &req.body, true).map_err(|e| e.to_string())?;
            return Ok(Response::json(200, json!({"success": true, "etag": vault.index_etag()})));
        }
        if path.starts_with("/api/vault/blob/") && put {
            if vault.state() == "v1" {
                return Err(Fail(403, "Migrate this legacy vault before making changes.".into()));
            }
            let id = percent_decode(&path["/api/vault/blob/".len()..]);
            validate_id(&id)?;
            require_v3(&req.body, "Payload")?;
            let target = vault.data_path(&id)?;
            if target.exists() {
                return Ok(Response::json(409, json!({"success": false, "error": "Identifier already exists"})));
            }
            atomic_write(&target, &req.body, true).map_err(|e| e.to_string())?;
            return Ok(Response::json(200, json!({"success": true, "id": id})));
        }
        if path == "/api/vault/delete" {
            let ids = dedup(id_list(&json_body(&req.body)?, "ids")?);
            let mut removed = 0;
            for id in ids {
                let target = vault.data_path(&id)?;
                if target.is_file() {
                    retry_sharing(|| std::fs::remove_file(&target)).map_err(|e| e.to_string())?;
                    removed += 1;
                }
            }
            return Ok(Response::json(200, json!({"success": true, "count": removed})));
        }
        if path == "/api/vault/snapshot" {
            let data = json_body(&req.body)?;
            let reason = data.get("reason").and_then(Value::as_str).unwrap_or("repair");
            if !SNAPSHOT_REASONS.contains(&reason) {
                return Err(Fail(400, "Unknown snapshot reason".into()));
            }
            let bundle = vault.recovery_bundle(reason, None)?;
            return Ok(Response::json(200, json!({"success": true, "bundle": bundle.file_name().unwrap().to_string_lossy()})));
        }
        if path == "/api/vault/quarantine" {
            let ids = dedup(id_list(&json_body(&req.body)?, "ids")?);
            if ids.is_empty() {
                return Err(Fail(400, "Nothing to quarantine".into()));
            }
            let mut extra = Map::new();
            extra.insert("quarantined".into(), json!(ids));
            let bundle = vault.recovery_bundle("quarantine", Some(extra))?;
            std::fs::create_dir_all(bundle.join("data")).map_err(|e| e.to_string())?;
            let mut moved = 0;
            for id in &ids {
                let source = vault.data_path(id)?;
                if source.is_file() {
                    retry_sharing(|| std::fs::rename(&source, bundle.join("data").join(id))).map_err(|e| e.to_string())?;
                    moved += 1;
                }
            }
            self.start_scan();
            return Ok(Response::json(200, json!({"success": true, "count": moved,
                                                  "bundle": bundle.file_name().unwrap().to_string_lossy()})));
        }
        if path == "/api/vault/password" {
            if let Some(remaining) = self.rate_limited(ip) {
                return Ok(Response::json(429, json!({"success": false,
                    "error": format!("Too many failed attempts. Try again in {remaining} seconds.")})));
            }
            let data = json_body(&req.body)?;
            if !vault.token_matches(data.get("old_token").and_then(Value::as_str).unwrap_or("")) {
                self.record_failure(ip);
                return Err(Fail(403, "Current password is incorrect.".into()));
            }
            if vault.state() == "v1" {
                return Err(Fail(403, "Migrate this legacy vault before changing its password.".into()));
            }
            let envelope = canonical_envelope(data.get("envelope").unwrap_or(&Value::Null))?;
            let verifier = data.get("verifier").and_then(Value::as_str).unwrap_or("");
            if !is_hex64(verifier) {
                return Err(Fail(400, "Invalid verifier".into()));
            }
            // The previous envelope stays recoverable with the previous password.
            vault.recovery_bundle("password-change", None)?;
            atomic_write(&vault.envelope, &envelope, true).map_err(|e| e.to_string())?;
            vault.write_auth(verifier)?;
            for legacy in [&vault.salt, &vault.dek] {
                if legacy.exists() {
                    retry_sharing(|| std::fs::remove_file(legacy)).map_err(|e| e.to_string())?;
                }
            }
            self.keep_only(&session);
            return Ok(Response::json(200, json!({"success": true})));
        }
        if path == "/api/vault/rewrite/begin" {
            let token = vault.begin_rewrite(rewrite)?;
            return Ok(Response::json(200, json!({"success": true, "token": token})));
        }
        if let Some(rest) = path.strip_prefix("/api/vault/rewrite/") {
            let parts: Vec<&str> = rest.split('/').collect();
            let token = parts.first().copied().unwrap_or("");
            if parts.len() == 3 && parts[1] == "blob" && put {
                vault.stage_blob(rewrite, token, &percent_decode(parts[2]), &req.body)?;
                return Ok(Response::json(200, json!({"success": true})));
            }
            if parts.len() == 2 && parts[1] == "commit" {
                let data = json_body(&req.body)?;
                let index = b64_field(&data, "index")?;
                let count = vault.commit_rewrite(rewrite, token, &index, data.get("envelope").unwrap_or(&Value::Null),
                                                 data.get("verifier").and_then(Value::as_str).unwrap_or(""))?;
                self.keep_only(&session);
                self.start_scan();
                return Ok(Response::json(200, json!({"success": true, "count": count})));
            }
            if parts.len() == 2 && parts[1] == "abort" {
                vault.abort_rewrite(rewrite);
                return Ok(Response::json(200, json!({"success": true})));
            }
        }
        if path == "/api/admin/cloud_backup" {
            return Err(Fail(400, "Google Drive backup isn't available in the Rust server preview yet.".into()));
        }
        if path == "/shutdown" {
            if !self.settings.enable_shutdown {
                return Err(Fail(403, "Remote shutdown is disabled. Set CRYPTHAVEN_ENABLE_SHUTDOWN=true to enable.".into()));
            }
            request_shutdown().map_err(|e| Fail(500, e.to_string()))?;
            println!("--- RECEIVED REMOTE SHUTDOWN COMMAND ---");
            return Ok(Response::json(200, json!({"success": true, "message": "PC shutting down in 5 seconds..."})));
        }
        Ok(Response::json(404, json!({"success": false, "error": "Not found"})))
    }
}

pub fn reject_host() -> Response {
    Response::json(421, json!({"error": "Unknown host"})).closing()
}

pub fn reject_cross_site() -> Response {
    Response::json(403, json!({"error": "Cross-site request blocked"})).closing()
}

pub fn reject_size(status: u16, message: &str) -> Response {
    Response::json(status, json!({"error": message})).closing()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn origin_rules() {
        assert!(same_origin(&headers(&[("sec-fetch-site", "same-origin")])));
        assert!(!same_origin(&headers(&[("sec-fetch-site", "cross-site")])));
        assert!(same_origin(&headers(&[("host", "127.0.0.1:8443"), ("origin", "https://127.0.0.1:8443")])));
        assert!(!same_origin(&headers(&[("host", "127.0.0.1:8443"), ("origin", "https://evil.example")])));
        assert!(!same_origin(&headers(&[("host", "a"), ("referer", "http://a/x")])));
    }

    #[test]
    fn hosts() {
        let s = Settings { version: "t".into(), allow_downloads: false, enable_shutdown: false, max_upload_bytes: 1,
                           allowed_hosts: ["127.0.0.1".to_string(), "::1".to_string()].into_iter().collect() };
        assert!(host_allowed(&s, &headers(&[("host", "127.0.0.1:8443")])));
        assert!(host_allowed(&s, &headers(&[("host", "[::1]:8443")])));
        assert!(!host_allowed(&s, &headers(&[("host", "attacker.example")])));
    }

    #[test]
    fn decoding() {
        assert_eq!(percent_decode("enc_a%2Eenc"), "enc_a.enc");
        assert_eq!(percent_decode("bad%zz"), "bad%zz");
        assert_eq!(percent_decode("end%2"), "end%2");
    }
}
