//! The zero-knowledge vault store: ciphertext files, the key envelope, the
//! sign-in verifier and the journaled rewrite. Nothing here can decrypt.
//!
//! Behaviour and on-disk formats match crypthaven_server.py exactly, so the
//! Python and Rust servers can open (and recover) each other's vaults.

use crate::platform::{atomic_write, retry_sharing};
use crate::util::{ct_eq, is_hex64, now_secs, pretty_json, sha256_hex, token_hex, utc_stamp};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const KEY_ENVELOPE_MAGIC: &str = "CryptHaven-KeyEnvelope";
pub const KEY_ENVELOPE_VERSION: i64 = 1;
pub const ARGON2_DEFAULTS: (i64, i64, i64) = (3, 65_536, 4);
const KEK_SALT_SIZE: usize = 32;
const WRAPPED_DEK_SIZE: usize = 12 + 32 + 16;
const V1_PBKDF2_ITERATIONS: i64 = 100_000;
const AUTH_RECORD_VERSION: i64 = 1;
pub const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;

pub type VResult<T> = Result<T, String>;

fn io_err(e: std::io::Error) -> String {
    e.to_string()
}

pub fn validate_id(value: &str) -> VResult<&str> {
    let ok = !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if ok { Ok(value) } else { Err("Invalid encrypted file identifier".into()) }
}

pub fn require_v3(data: &[u8], what: &str) -> VResult<()> {
    if data.len() < 1 + 12 + 16 || data[0] != 0x03 {
        return Err(format!("{what} must be v3 AES-256-GCM ciphertext"));
    }
    Ok(())
}

fn first_byte(path: &Path) -> std::io::Result<i32> {
    let mut f = fs::File::open(path)?;
    let mut b = [0u8; 1];
    Ok(if f.read(&mut b)? == 1 { b[0] as i32 } else { -1 })
}

pub struct MigrationPaths {
    pub stage: PathBuf,
    pub backup_data: PathBuf,
    pub backup_index: PathBuf,
    pub backup_envelope: PathBuf,
}

#[derive(Default)]
pub struct RewriteState {
    pub token: Option<String>,
    pub started: f64,
    pub touched: f64,
}

pub struct Vault {
    pub root: PathBuf,
    pub data: PathBuf,
    pub salt: PathBuf,
    pub index: PathBuf,
    pub dek: PathBuf,
    pub envelope: PathBuf,
    pub journal: PathBuf,
    pub auth: PathBuf,
    pub recovery: PathBuf,
    pub legacy_cert: PathBuf,
    pub legacy_key: PathBuf,
}

/// Classify a vault folder without changing it (same rules as the Python server).
pub fn metadata_state(root: &Path) -> &'static str {
    let has = |name: &str| root.join(name).exists();
    let (salt, index, dek, envelope) =
        (has("vault_salt.bin"), has("vault_index.json"), has("vault_dek.bin"), has("vault_key_envelope.json"));
    let has_data = fs::read_dir(root.join("data"))
        .map(|mut it| it.any(|e| e.map(|e| e.path().is_file()).unwrap_or(false)))
        .unwrap_or(false);
    if index && envelope {
        "v3"
    } else if index && salt && dek {
        "v2"
    } else if index && salt && !dek && !envelope {
        "legacy"
    } else if !(salt || index || dek || envelope || has_data) {
        "empty"
    } else {
        "damaged"
    }
}

impl Vault {
    pub fn new(root: &Path) -> Self {
        let root = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
        let j = |name: &str| root.join(name);
        Vault {
            data: j("data"),
            salt: j("vault_salt.bin"),
            index: j("vault_index.json"),
            dek: j("vault_dek.bin"),
            envelope: j("vault_key_envelope.json"),
            journal: j("vault_migration.json"),
            auth: j("vault_auth.json"),
            recovery: j("vault_recovery"),
            legacy_cert: j("vault_cert.pem"),
            legacy_key: j("vault_key.pem"),
            root,
        }
    }

    /// "v3", "v2", "v1" (legacy Fernet), "empty" or "damaged".
    pub fn state(&self) -> &'static str {
        match metadata_state(&self.root) {
            "legacy" => "v1",
            other => other,
        }
    }

    /// The path of one ciphertext file, refusing anything that escapes data/.
    pub fn data_path(&self, id: &str) -> VResult<PathBuf> {
        validate_id(id)?;
        let path = self.data.join(id);
        if fs::symlink_metadata(&path).is_ok() {
            let root = fs::canonicalize(&self.data).map_err(io_err)?;
            let real = fs::canonicalize(&path).map_err(io_err)?;
            if !real.starts_with(&root) || real == root {
                return Err("Path traversal blocked".into());
            }
        }
        Ok(path)
    }

    fn read_envelope(&self) -> Option<Value> {
        serde_json::from_slice(&fs::read(&self.envelope).ok()?).ok()
    }

    pub fn envelope_json(&self) -> VResult<Value> {
        self.read_envelope().ok_or_else(|| "Unreadable key envelope".into())
    }

    pub fn kdf_salt(&self) -> Option<Vec<u8>> {
        match self.state() {
            "v3" => B64.decode(self.read_envelope()?.get("salt")?.as_str()?).ok(),
            "v2" | "v1" => fs::read(&self.salt).ok(),
            _ => None,
        }
    }

    pub fn public_kdf(&self) -> Value {
        let Some(salt) = self.kdf_salt() else { return Value::Null };
        let salt = B64.encode(salt);
        match self.state() {
            "v3" => {
                let Some(env) = self.read_envelope() else { return Value::Null };
                let int = |k: &str| env.get(k).and_then(Value::as_i64).unwrap_or(0);
                json!({"kind": "argon2id", "salt": salt, "time_cost": int("time_cost"),
                       "memory_cost": int("memory_cost"), "parallelism": int("parallelism")})
            }
            "v2" => json!({"kind": "argon2id", "salt": salt, "time_cost": ARGON2_DEFAULTS.0,
                           "memory_cost": ARGON2_DEFAULTS.1, "parallelism": ARGON2_DEFAULTS.2}),
            _ => json!({"kind": "pbkdf2-sha256", "salt": salt, "iterations": V1_PBKDF2_ITERATIONS}),
        }
    }

    fn salt_fingerprint(salt: &[u8]) -> String {
        sha256_hex(&[b"CryptHaven-salt:".as_slice(), salt].concat())
    }

    /// The stored verifier, only if it belongs to the vault's current salt.
    pub fn read_auth(&self) -> Option<String> {
        let salt = self.kdf_salt()?;
        let record: Value = serde_json::from_slice(&fs::read(&self.auth).ok()?).ok()?;
        let verifier = record.get("verifier")?.as_str()?;
        let fingerprint = record.get("salt_fingerprint")?.as_str()?;
        (record.get("version")?.as_i64()? == AUTH_RECORD_VERSION
            && is_hex64(verifier)
            && ct_eq(fingerprint.as_bytes(), Self::salt_fingerprint(&salt).as_bytes()))
        .then(|| verifier.to_string())
    }

    pub fn write_auth(&self, verifier: &str) -> VResult<()> {
        if !is_hex64(verifier) {
            return Err("Invalid verifier".into());
        }
        let salt = self.kdf_salt().ok_or("Vault has no key-derivation salt")?;
        let record = json!({"version": AUTH_RECORD_VERSION, "verifier": verifier,
                            "salt_fingerprint": Self::salt_fingerprint(&salt)});
        atomic_write(&self.auth, &pretty_json(&record), true).map_err(io_err)
    }

    pub fn token_matches(&self, token_hex: &str) -> bool {
        let Some(verifier) = self.read_auth() else { return false };
        if !is_hex64(token_hex) {
            return false;
        }
        let Ok(token) = hex::decode(token_hex) else { return false };
        ct_eq(sha256_hex(&token).as_bytes(), verifier.as_bytes())
    }

    pub fn index_etag(&self) -> String {
        match fs::read(&self.index) {
            Ok(bytes) => format!("\"{}\"", sha256_hex(&bytes)),
            Err(_) => "\"\"".into(),
        }
    }

    pub fn index_marker(&self) -> Option<i32> {
        self.index.exists().then(|| first_byte(&self.index).unwrap_or(-1))
    }

    /// Structure-only listing of data/: names, sizes and format markers.
    pub fn inventory(&self) -> Value {
        let mut files: Vec<Value> = Vec::new();
        let mut unexpected: Vec<Value> = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.data) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let Ok(kind) = entry.file_type() else { continue };
                if !kind.is_file() {
                    unexpected.push(json!({"name": name, "type": if kind.is_symlink() { "symlink" } else { "directory" }}));
                    continue;
                }
                if validate_id(&name).is_err() {
                    unexpected.push(json!({"name": name, "type": "invalid filename"}));
                    continue;
                }
                let Ok(meta) = entry.metadata() else { continue };
                let Ok(marker) = first_byte(&entry.path()) else { continue };
                let format = match marker { 3 => 3, 2 => 2, _ => 1 };
                files.push(json!({"id": name, "size": meta.len(), "format": format}));
            }
        }
        files.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        json!({"files": files, "unexpected": unexpected})
    }

    /// The v3 "seal" and storage totals, computed from headers only.
    pub fn header_scan(&self) -> Value {
        let inventory = self.inventory();
        let files = inventory["files"].as_array().cloned().unwrap_or_default();
        let legacy: Vec<Value> = files.iter().filter(|f| f["format"] != 3).map(|f| f["id"].clone()).collect();
        let bytes: u64 = files.iter().filter_map(|f| f["size"].as_u64()).sum();
        let unexpected = inventory["unexpected"].as_array().map(|a| !a.is_empty()).unwrap_or(false);
        json!({
            "sealed": self.state() == "v3" && self.index_marker() == Some(3) && legacy.is_empty() && !unexpected,
            "legacy_ids": legacy, "files": files.len(), "bytes": bytes,
        })
    }

    /// Copy the encrypted index (and envelope) aside before a client-side repair.
    pub fn recovery_bundle(&self, reason: &str, extra: Option<Map<String, Value>>) -> VResult<PathBuf> {
        let stamp = utc_stamp();
        fs::create_dir_all(&self.recovery).map_err(io_err)?;
        let bundle = self.recovery.join(format!("{reason}-{stamp}"));
        fs::create_dir(&bundle).map_err(io_err)?;
        for source in [&self.index, &self.envelope] {
            if source.exists() {
                fs::copy(source, bundle.join(source.file_name().unwrap())).map_err(io_err)?;
            }
        }
        let mut manifest = Map::new();
        manifest.insert("created".into(), json!(stamp));
        manifest.insert("reason".into(), json!(reason));
        for (k, v) in extra.unwrap_or_default() {
            manifest.insert(k, v);
        }
        atomic_write(&bundle.join("manifest.json"), &pretty_json(&Value::Object(manifest)), true).map_err(io_err)?;
        Ok(bundle)
    }

    // ── Journaled rewrite (browser-side migration and key rotation) ──────

    pub fn migration_paths(&self, token: &str) -> VResult<MigrationPaths> {
        if token.len() != 32 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid migration token".into());
        }
        let j = |prefix: &str| self.root.join(format!(".migration-{prefix}-{token}"));
        Ok(MigrationPaths {
            stage: j("stage"),
            backup_data: j("backup-data"),
            backup_index: j("backup-index"),
            backup_envelope: j("backup-envelope"),
        })
    }

    fn safe_remove_tree(&self, path: &Path) -> VResult<()> {
        if !path.starts_with(&self.root) || path == self.root {
            return Err("Refusing to remove path outside vault".into());
        }
        if path.is_dir() {
            retry_sharing(|| fs::remove_dir_all(path)).map_err(io_err)?;
        }
        Ok(())
    }

    /// Finish cleanup or roll back a journaled rewrite after an interruption.
    pub fn recover_interrupted_migration(&self) -> VResult<()> {
        if !self.journal.exists() {
            return Ok(());
        }
        let run = || -> VResult<()> {
            let journal: Value = serde_json::from_slice(&fs::read(&self.journal).map_err(io_err)?).map_err(|e| e.to_string())?;
            let paths = self.migration_paths(journal["token"].as_str().unwrap_or(""))?;
            let expected = journal["new_envelope_sha256"].as_str().unwrap_or("");
            let committed = !expected.is_empty()
                && fs::read(&self.envelope).map(|b| ct_eq(sha256_hex(&b).as_bytes(), expected.as_bytes())).unwrap_or(false);
            if !committed {
                if paths.backup_data.is_dir() {
                    if self.data.is_dir() {
                        self.safe_remove_tree(&self.data)?;
                    }
                    retry_sharing(|| fs::rename(&paths.backup_data, &self.data)).map_err(io_err)?;
                }
                if paths.backup_index.exists() {
                    retry_sharing(|| fs::rename(&paths.backup_index, &self.index)).map_err(io_err)?;
                }
                if paths.backup_envelope.exists() {
                    retry_sharing(|| fs::rename(&paths.backup_envelope, &self.envelope)).map_err(io_err)?;
                } else if journal["previous_envelope"] == Value::Bool(false) && self.envelope.exists() {
                    fs::remove_file(&self.envelope).map_err(io_err)?;
                }
            } else if journal["remove_legacy_keys"] == Value::Bool(true) {
                for legacy in [&self.salt, &self.dek] {
                    if legacy.exists() {
                        fs::remove_file(legacy).map_err(io_err)?;
                    }
                }
            }
            self.safe_remove_tree(&paths.stage)?;
            self.safe_remove_tree(&paths.backup_data)?;
            for p in [&paths.backup_index, &paths.backup_envelope] {
                if p.exists() {
                    fs::remove_file(p).map_err(io_err)?;
                }
            }
            fs::remove_file(&self.journal).map_err(io_err)
        };
        run().map_err(|e| format!("Vault migration recovery failed: {e}"))
    }

    pub fn begin_rewrite(&self, st: &mut RewriteState) -> VResult<String> {
        if self.journal.exists() {
            return Err("A previous migration still needs recovery; restart CryptHaven first".into());
        }
        self.abort_rewrite(st);
        let token = token_hex(16);
        let stage_data = self.migration_paths(&token)?.stage.join("data");
        if stage_data.exists() {
            return Err("Rewrite stage already exists".into());
        }
        fs::create_dir_all(&stage_data).map_err(io_err)?;
        st.token = Some(token.clone());
        st.started = now_secs();
        st.touched = st.started;
        Ok(token)
    }

    pub fn abort_rewrite(&self, st: &mut RewriteState) {
        if let Some(token) = st.token.take() {
            if let Ok(paths) = self.migration_paths(&token) {
                let _ = self.safe_remove_tree(&paths.stage);
            }
        }
    }

    pub fn stage_blob(&self, st: &mut RewriteState, token: &str, id: &str, data: &[u8]) -> VResult<()> {
        if token.is_empty() || st.token.as_deref() != Some(token) {
            return Err("No such rewrite in progress".into());
        }
        require_v3(data, "Staged payload")?;
        let target = self.migration_paths(token)?.stage.join("data").join(validate_id(id)?);
        atomic_write(&target, data, true).map_err(io_err)?;
        st.touched = now_secs();
        Ok(())
    }

    /// Swap a fully re-encrypted vault in through a journal. The staged files
    /// must replace every current payload exactly, or nothing changes.
    pub fn commit_rewrite(&self, st: &mut RewriteState, token: &str, index: &[u8], envelope: &Value, verifier: &str) -> VResult<usize> {
        if token.is_empty() || st.token.as_deref() != Some(token) {
            return Err("No such rewrite in progress".into());
        }
        let validated = (|| -> VResult<(Vec<u8>, usize)> {
            require_v3(index, "Index")?;
            let envelope_bytes = canonical_envelope(envelope)?;
            if !is_hex64(verifier) {
                return Err("Invalid verifier".into());
            }
            let stage_data = self.migration_paths(token)?.stage.join("data");
            let current = self.inventory();
            if current["unexpected"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
                return Err("Resolve unexpected entries in the data folder first".into());
            }
            let current_ids: std::collections::BTreeSet<String> = current["files"].as_array().unwrap()
                .iter().filter_map(|f| f["id"].as_str().map(String::from)).collect();
            let mut staged_ids = std::collections::BTreeSet::new();
            for entry in fs::read_dir(&stage_data).map_err(io_err)?.flatten() {
                if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    staged_ids.insert(entry.file_name().to_string_lossy().into_owned());
                }
            }
            if staged_ids != current_ids {
                return Err(format!("Staged files do not match the vault ({} missing, {} extra)",
                                   current_ids.difference(&staged_ids).count(), staged_ids.difference(&current_ids).count()));
            }
            for id in &staged_ids {
                if first_byte(&stage_data.join(id)).map_err(io_err)? != 3 {
                    return Err("Every staged payload must be v3".into());
                }
            }
            Ok((envelope_bytes, staged_ids.len()))
        })();
        let (envelope_bytes, count) = match validated {
            Ok(v) => v,
            Err(e) => {
                // A refused commit leaves the vault untouched and frees it for normal use.
                self.abort_rewrite(st);
                return Err(e);
            }
        };
        let paths = self.migration_paths(token)?;
        let stage_data = paths.stage.join("data");
        let mut journal_written = false;
        let swap = (|| -> VResult<()> {
            fs::copy(&self.index, &paths.backup_index).map_err(io_err)?;
            let previous_envelope = self.envelope.exists();
            if previous_envelope {
                fs::copy(&self.envelope, &paths.backup_envelope).map_err(io_err)?;
            }
            let journal = json!({"token": token, "source_version": self.state(), "previous_envelope": previous_envelope,
                                 "remove_legacy_keys": true, "new_envelope_sha256": sha256_hex(&envelope_bytes)});
            atomic_write(&self.journal, &pretty_json(&journal), true).map_err(io_err)?;
            journal_written = true;
            retry_sharing(|| fs::rename(&self.data, &paths.backup_data)).map_err(io_err)?;
            retry_sharing(|| fs::rename(&stage_data, &self.data)).map_err(io_err)?;
            atomic_write(&self.index, index, true).map_err(io_err)?;
            atomic_write(&self.envelope, &envelope_bytes, true).map_err(io_err)?;
            Ok(())
        })();
        st.token = None;
        match swap {
            Ok(()) => {
                self.recover_interrupted_migration()?;
                self.write_auth(verifier)?;
                Ok(count)
            }
            Err(e) => {
                if journal_written {
                    self.recover_interrupted_migration()?;
                }
                let _ = self.safe_remove_tree(&paths.stage);
                Err(e)
            }
        }
    }
}

/// Validate a browser-built key envelope and serialize it exactly like the Python writer.
pub fn canonical_envelope(fields: &Value) -> VResult<Vec<u8>> {
    let obj = fields.as_object().ok_or("Invalid key envelope")?;
    let int = |k: &str| obj.get(k).and_then(Value::as_i64).ok_or_else(|| "Invalid key envelope".to_string());
    let (t, m, p) = (int("time_cost")?, int("memory_cost")?, int("parallelism")?);
    let b64 = |k: &str| {
        obj.get(k).and_then(Value::as_str).and_then(|s| B64.decode(s).ok()).ok_or_else(|| "Invalid key envelope".to_string())
    };
    let (salt, wrapped) = (b64("salt")?, b64("wrapped_dek")?);
    if obj.get("magic").and_then(Value::as_str) != Some(KEY_ENVELOPE_MAGIC)
        || obj.get("version").and_then(Value::as_i64) != Some(KEY_ENVELOPE_VERSION)
        || obj.get("kdf").and_then(Value::as_str) != Some("argon2id")
    {
        return Err("Unsupported key envelope".into());
    }
    if !((1..=10).contains(&t) && (8192..=1_048_576).contains(&m) && (1..=16).contains(&p)) {
        return Err("Unsafe key derivation parameters".into());
    }
    // Lexicographic, like Python's tuple comparison in the reference server.
    if (t, m, p) < ARGON2_DEFAULTS {
        return Err("Key derivation parameters are weaker than the CryptHaven minimum".into());
    }
    if salt.len() != KEK_SALT_SIZE || wrapped.len() != WRAPPED_DEK_SIZE {
        return Err("Invalid key envelope".into());
    }
    Ok(pretty_json(&json!({
        "kdf": "argon2id", "magic": KEY_ENVELOPE_MAGIC, "memory_cost": m, "parallelism": p,
        "salt": B64.encode(salt), "time_cost": t, "version": KEY_ENVELOPE_VERSION, "wrapped_dek": B64.encode(wrapped),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope() -> Value {
        json!({"magic": KEY_ENVELOPE_MAGIC, "version": 1, "kdf": "argon2id", "time_cost": 3, "memory_cost": 65536,
               "parallelism": 4, "salt": B64.encode([1u8; 32]), "wrapped_dek": B64.encode([2u8; 60])})
    }

    #[test]
    fn ids() {
        assert!(validate_id("enc_abc123.enc").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "x y", &"a".repeat(129)] {
            assert!(validate_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn envelope_is_canonical_and_refuses_weak_parameters() {
        let bytes = canonical_envelope(&envelope()).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("{\n  \"kdf\": \"argon2id\",\n  \"magic\""));
        let mut weak = envelope();
        weak["memory_cost"] = json!(32768);
        assert!(canonical_envelope(&weak).is_err());
        let mut short = envelope();
        short["wrapped_dek"] = json!(B64.encode([0u8; 59]));
        assert!(canonical_envelope(&short).is_err());
    }

    #[test]
    fn v3_marker() {
        assert!(require_v3(&[3u8; 29], "x").is_ok());
        assert!(require_v3(&[2u8; 29], "x").is_err());
        assert!(require_v3(&[3u8; 28], "x").is_err());
    }
}
