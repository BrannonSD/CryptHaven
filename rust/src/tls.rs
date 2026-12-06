//! TLS for the HTTPS listener: the certificate store (shared with the Python
//! server, so switching servers keeps the same certificates) and the
//! key-exchange policy, proven by in-memory handshakes before anything binds.
//!
//! Two certificates are served per connection from the client's
//! signature_algorithms: ML-DSA-65 (post-quantum) to clients that offer it,
//! RSA-2048 to everyone else.

use crate::platform::{atomic_write, protect_secret, unprotect_secret};
use crate::util::fill_random;
use crate::vault::Vault;
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const HYBRID_GROUP: &str = "X25519MLKEM768";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Hybrid,
    Strict,
    Compat,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Hybrid => "hybrid",
            Mode::Strict => "strict",
            Mode::Compat => "compat",
        }
    }
}

/// Choose the TLS mode; unknown or conflicting settings fail closed.
pub fn resolve_mode(cli: Option<&str>, env: Option<&str>) -> Result<Mode, String> {
    fn parse(value: Option<&str>, source: &str) -> Result<Option<Mode>, String> {
        let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
        match v.to_ascii_lowercase().as_str() {
            "hybrid" => Ok(Some(Mode::Hybrid)),
            "strict" => Ok(Some(Mode::Strict)),
            "compat" => Ok(Some(Mode::Compat)),
            _ => Err(format!("Unknown TLS mode {v:?} from {source}. Expected one of: hybrid, strict, compat.")),
        }
    }
    let from_cli = parse(cli, "--tls-mode")?;
    let from_env = parse(env, "CRYPTHAVEN_TLS_MODE")?;
    if let (Some(a), Some(b)) = (from_cli, from_env) {
        if a != b {
            return Err(format!("Conflicting TLS modes: --tls-mode {} and CRYPTHAVEN_TLS_MODE={}. \
                                Refusing to start HTTPS until only one mode is requested.", a.name(), b.name()));
        }
    }
    Ok(from_cli.or(from_env).unwrap_or(Mode::Hybrid))
}

fn provider(mode: Mode) -> CryptoProvider {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = match mode {
        Mode::Strict => vec![X25519MLKEM768],
        _ => vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1],
    };
    p
}

// ── Certificate store ─────────────────────────────────────────────────────

pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivatePkcs8KeyDer<'static>,
    pub pem: String,
    pub description: String,
}

pub struct TlsStore {
    dir: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    secret: PathBuf,
    pq_cert: PathBuf,
    pq_key: PathBuf,
    bundle: PathBuf,
}

const PKCS8_LABEL: &str = "ENCRYPTED PRIVATE KEY";
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// "RSA-2048 / SHA-256 self-signed (...)" like the Python server's description.
fn describe(cert_der: &[u8]) -> (String, bool) {
    if contains(cert_der, OID_ML_DSA_65) {
        return ("ML-DSA-65 self-signed (post-quantum authentication)".into(), true);
    }
    if contains(cert_der, OID_RSA) {
        // The RSA public key's modulus length gives the key size.
        let bits = rsa_bits(cert_der).map(|b| format!("RSA-{b}")).unwrap_or_else(|| "RSA".into());
        return (format!("{bits} / SHA-256 self-signed (classical authentication, not post-quantum)"), false);
    }
    if contains(cert_der, OID_EC) {
        return ("ECDSA P-256 / SHA-256 self-signed (classical authentication, not post-quantum)".into(), false);
    }
    ("self-signed (classical authentication, not post-quantum)".into(), false)
}

fn rsa_bits(cert_der: &[u8]) -> Option<usize> {
    // RSAPublicKey inside the SPKI BIT STRING: 30 82 xx xx 02 82 LL LL 00 <modulus>
    let pos = cert_der.windows(2).position(|w| w == [0x02, 0x82])?;
    let len = u16::from_be_bytes([*cert_der.get(pos + 2)?, *cert_der.get(pos + 3)?]) as usize;
    let lead_zero = *cert_der.get(pos + 4)? == 0;
    Some((len - lead_zero as usize) * 8)
}

impl TlsStore {
    pub fn new(dir: PathBuf) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let j = |n: &str| dir.join(n);
        Ok(TlsStore {
            cert: j("server_cert.pem"),
            key: j("server_key.pem"),
            secret: j("server_key.secret"),
            pq_cert: j("server_cert_mldsa65.pem"),
            pq_key: j("server_key_mldsa65.pem"),
            bundle: j("trust_bundle.pem"),
            dir,
        })
    }

    pub fn default_dir() -> PathBuf {
        std::env::var_os("CRYPTHAVEN_TLS_DIR").map(PathBuf::from).unwrap_or_else(|| crate::platform::config_dir().join("tls"))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Random passphrase that encrypts the private keys, protected by DPAPI on Windows.
    fn passphrase(&self) -> Result<Vec<u8>, String> {
        if let Ok(stored) = std::fs::read(&self.secret) {
            if let Ok(pass) = unprotect_secret(&stored) {
                if !pass.is_empty() {
                    return Ok(pass);
                }
            }
        }
        let mut raw = [0u8; 32];
        fill_random(&mut raw);
        let pass = base64::engine::general_purpose::URL_SAFE.encode(raw).into_bytes();
        atomic_write(&self.secret, &protect_secret(&pass).map_err(|e| e.to_string())?, true).map_err(|e| e.to_string())?;
        for stale in [&self.cert, &self.key, &self.pq_cert, &self.pq_key, &self.bundle] {
            let _ = std::fs::remove_file(stale);
        }
        Ok(pass)
    }

    fn load(&self, cert_path: &Path, key_path: &Path, pass: &[u8]) -> Option<Identity> {
        let pem = std::fs::read_to_string(cert_path).ok()?;
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>().ok()?;
        let key_pem = std::fs::read_to_string(key_path).ok()?;
        let (label, doc) = pkcs8::der::SecretDocument::from_pem(&key_pem).ok()?;
        if label != PKCS8_LABEL {
            return None;
        }
        let encrypted = pkcs8::EncryptedPrivateKeyInfoRef::try_from(doc.as_bytes()).ok()?;
        let plain = encrypted.decrypt(pass).ok()?;
        let key = PrivatePkcs8KeyDer::from(plain.as_bytes().to_vec());
        let (description, _post_quantum) = describe(chain.first()?.as_ref());
        Some(Identity { chain, key, pem, description })
    }

    fn save(&self, cert_path: &Path, key_path: &Path, cert_pem: &str, key_der: &[u8], pass: &[u8]) -> Result<(), String> {
        let mut salt = [0u8; 16];
        let mut iv = [0u8; 16];
        fill_random(&mut salt);
        fill_random(&mut iv);
        // PBKDF2-HMAC-SHA256 + AES-256-CBC: what OpenSSL and Python's cryptography read.
        let params = pkcs8::pkcs5::pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(2048, &salt, iv).map_err(|e| e.to_string())?;
        let info = pkcs8::PrivateKeyInfoRef::try_from(key_der).map_err(|e| e.to_string())?;
        let encrypted = info.encrypt_with_params(params, pass).map_err(|e| e.to_string())?;
        let key_pem = encrypted.to_pem(PKCS8_LABEL, pkcs8::LineEnding::LF).map_err(|e| e.to_string())?;
        atomic_write(key_path, key_pem.as_bytes(), true).map_err(|e| e.to_string())?;
        atomic_write(cert_path, cert_pem.as_bytes(), false).map_err(|e| e.to_string())
    }

    fn covers(identity: &Identity, ips: &[IpAddr]) -> bool {
        let Some(leaf) = identity.chain.first() else { return false };
        let Ok(cert) = webpki::EndEntityCert::try_from(leaf) else { return false };
        ips.iter().all(|ip| cert.verify_is_valid_for_subject_name(&ServerName::IpAddress((*ip).into())).is_ok())
    }

    fn generate(common_name: &str, lan: &[Ipv4Addr], post_quantum: bool) -> Result<(String, Vec<u8>), String> {
        use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).map_err(|e| e.to_string())?;
        params.subject_alt_names.push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        for ip in lan {
            params.subject_alt_names.push(SanType::IpAddress(IpAddr::V4(*ip)));
        }
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CountryName, "US");
        dn.push(DnType::OrganizationName, "CryptHaven TLS");
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        let (y, m, d) = crate::util::civil_today();
        params.not_before = rcgen::date_time_ymd(y, m, d);
        params.not_after = rcgen::date_time_ymd(y + 10, m, d.min(28));
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&{
            let mut s = [0u8; 16];
            fill_random(&mut s);
            s[0] &= 0x7f;
            s
        }));
        let alg = if post_quantum { &rcgen::PKCS_ML_DSA_65 } else { &rcgen::PKCS_RSA_SHA256 };
        let key = KeyPair::generate_for(alg).map_err(|e| format!("key generation failed: {e}"))?;
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        Ok((cert.pem(), key.serialize_der()))
    }

    /// Classical (and, unless disabled, ML-DSA-65) identities that cover every listener.
    pub fn ensure(&self, local_ip: &str, lan: &[Ipv4Addr], vault: &Vault, want_pq: bool)
        -> Result<(Identity, Option<Identity>), String> {
        let pass = self.passphrase()?;
        let mut ips: Vec<IpAddr> = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        ips.extend(lan.iter().map(|ip| IpAddr::V4(*ip)));

        let mut classical = self.load(&self.cert, &self.key, &pass).filter(|id| Self::covers(id, &ips));
        if classical.is_none() {
            classical = self.import_legacy(vault, &pass).filter(|id| Self::covers(id, &ips));
        }
        let classical = match classical {
            Some(id) => id,
            None => {
                let (pem, key) = Self::generate(local_ip, lan, false)?;
                self.save(&self.cert, &self.key, &pem, &key, &pass)?;
                eprintln!("Generated a 2048-bit RSA self-signed TLS certificate.");
                self.load(&self.cert, &self.key, &pass).ok_or("could not reload the new certificate")?
            }
        };
        for legacy in [&vault.legacy_key, &vault.legacy_cert] {
            let _ = std::fs::remove_file(legacy);
        }

        let pq = if want_pq {
            match self.load(&self.pq_cert, &self.pq_key, &pass).filter(|id| Self::covers(id, &ips)) {
                Some(id) => Some(id),
                None => match Self::generate(local_ip, lan, true) {
                    Ok((pem, key)) => {
                        self.save(&self.pq_cert, &self.pq_key, &pem, &key, &pass)?;
                        eprintln!("Generated an ML-DSA-65 (post-quantum) self-signed TLS certificate.");
                        self.load(&self.pq_cert, &self.pq_key, &pass)
                    }
                    Err(e) => {
                        eprintln!("Post-quantum certificate notice: {e}; serving the classical certificate only.");
                        None
                    }
                },
            }
        } else {
            let _ = std::fs::remove_file(&self.pq_cert);
            let _ = std::fs::remove_file(&self.pq_key);
            None
        };
        let mut bundle = classical.pem.trim_end().to_string() + "\n";
        if let Some(pq) = &pq {
            bundle += pq.pem.trim_end();
            bundle += "\n";
        }
        atomic_write(&self.bundle, bundle.as_bytes(), false).map_err(|e| e.to_string())?;
        Ok((classical, pq))
    }

    /// Move a pre-0.3.3 certificate out of the vault folder, encrypting its key.
    fn import_legacy(&self, vault: &Vault, pass: &[u8]) -> Option<Identity> {
        let cert_pem = std::fs::read_to_string(&vault.legacy_cert).ok()?;
        let PrivateKeyDer::Pkcs8(key) = PrivateKeyDer::from_pem_file(&vault.legacy_key).ok()? else { return None };
        self.save(&self.cert, &self.key, &cert_pem, key.secret_pkcs8_der(), pass).ok()?;
        eprintln!("Moved the existing TLS certificate out of the vault folder; its key is now encrypted.");
        self.load(&self.cert, &self.key, pass)
    }
}

// ── Policy ────────────────────────────────────────────────────────────────

pub struct Policy {
    pub mode: Mode,
    config: Arc<ServerConfig>,
    has_pq: bool,
    pub status: Value,
    pub classical_signature: &'static str,
}

/// Chooses the certificate per connection. rustls calls this after version
/// negotiation with the client's signature schemes already reduced to those
/// usable with the negotiated suites, so ML-DSA only appears for TLS 1.3.
#[derive(Debug)]
struct DualCert {
    classical: Arc<CertifiedKey>,
    pq: Option<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for DualCert {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match &self.pq {
            Some(pq) if hello.signature_schemes().contains(&SignatureScheme::ML_DSA_65) => Some(pq.clone()),
            _ => Some(self.classical.clone()),
        }
    }
}

fn certified(provider: &CryptoProvider, identity: &Identity) -> Result<Arc<CertifiedKey>, String> {
    let key = provider.key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(identity.key.clone_key()))
        .map_err(|e| format!("private key rejected: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(identity.chain.clone(), key)))
}

impl Policy {
    pub fn build(mode: Mode, classical: &Identity, pq: Option<&Identity>) -> Result<Policy, String> {
        let provider = provider(mode);
        let classical_key = certified(&provider, classical)?;
        let (pq_key, pq_reason) = match pq.map(|id| certified(&provider, id)) {
            Some(Ok(key)) => (Some(key), String::new()),
            Some(Err(e)) => (None, format!("ML-DSA certificate refused: {e}")),
            None => (None, "no ML-DSA certificate".to_string()),
        };
        let has_pq = pq_key.is_some();
        let versions: &[&rustls::SupportedProtocolVersion] = match mode {
            Mode::Compat => &[&rustls::version::TLS13, &rustls::version::TLS12],
            _ => &[&rustls::version::TLS13],
        };
        let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(versions)
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(DualCert { classical: classical_key, pq: pq_key }));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.ignore_client_order = true;
        let classical_signature = if classical.description.starts_with("RSA") { "rsa_pss_rsae_sha256" } else { "ecdsa_secp256r1_sha256" };
        let mut policy = Policy { mode, config: Arc::new(config), has_pq, status: Value::Null, classical_signature };
        let mut trusted = vec![classical.chain[0].clone()];
        if let Some(id) = pq.filter(|_| has_pq) {
            trusted.push(id.chain[0].clone());
        }
        let mut report = policy.verify(&trusted);
        report["certificate"] = json!(classical.description);
        report["pq_certificate"] = pq.filter(|_| has_pq).map(|id| json!(id.description)).unwrap_or(Value::Null);
        report["pq_authentication"] = json!(has_pq);
        report["pq_authentication_reason"] = json!(pq_reason);
        report["minimum_tls_version"] = json!(if mode == Mode::Compat { "TLSv1.2" } else { "TLSv1.3" });
        if report["verified"] != json!(true) {
            return Err(format!("TLS {} policy self-check failed; refusing to serve HTTPS: {}", mode.name(), report["failures"]));
        }
        policy.status = report;
        Ok(policy)
    }

    pub fn config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }

    /// Whether this connection was authenticated with the ML-DSA certificate:
    /// exactly when the client offered ML-DSA-65 and TLS 1.3 was negotiated
    /// (the same rule DualCert applies).
    pub fn used_pq(&self, offered_mldsa: bool, conn: &rustls::ServerConnection) -> bool {
        self.has_pq && offered_mldsa && conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
    }

    pub fn summary(&self) -> String {
        let fallback = match self.mode {
            Mode::Strict => "classical-only clients rejected",
            Mode::Hybrid => "classical TLS 1.3 fallback allowed",
            Mode::Compat => "classical TLS 1.2/1.3 fallback allowed",
        };
        let auth = if self.has_pq {
            "ML-DSA-65 certificate for clients that support it, RSA-2048 otherwise"
        } else {
            "RSA-2048 certificate"
        };
        format!("mode={}, {}+, prefers {HYBRID_GROUP}, {fallback}; {auth}; self-check {} (rustls {} / aws-lc-rs)",
                self.mode.name(), self.status["minimum_tls_version"].as_str().unwrap_or("TLSv1.3"),
                if self.status["verified"] == json!(true) { "passed" } else { "FAILED" }, RUSTLS_VERSION)
    }

    fn verify(&self, trusted: &[CertificateDer<'static>]) -> Value {
        use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
        let strict = self.mode == Mode::Strict;
        let compat = self.mode == Mode::Compat;
        let mut probes = serde_json::Map::new();
        let mut failures: Vec<String> = Vec::new();
        let mut cases: Vec<(&str, Vec<&'static dyn rustls::crypto::SupportedKxGroup>, bool, bool, Option<&str>, Option<bool>)> = vec![
            // name, client groups, TLS 1.2 only, expect accepted, expected group, expect PQ certificate
            ("hybrid_client", vec![X25519MLKEM768], false, true, Some(HYBRID_GROUP), None),
            ("classical_only_tls13_client", vec![X25519, SECP256R1, SECP384R1], false, !strict, None, None),
            ("tls12_only_client", vec![X25519, SECP256R1], true, compat, None, None),
        ];
        if self.has_pq {
            cases.push(("classical_signature_client", vec![X25519MLKEM768], false, true, Some(HYBRID_GROUP), Some(false)));
            cases.push(("pq_signature_client", vec![X25519MLKEM768], false, true, Some(HYBRID_GROUP), Some(true)));
        }
        for (name, groups, tls12, expect_accept, expect_group, expect_pq) in cases {
            let outcome = self.probe(trusted, groups, tls12, expect_pq == Some(false) || tls12);
            let accepted = outcome.get("accepted") == Some(&json!(true));
            if accepted != expect_accept {
                failures.push(format!("{name}: expected {}, got {outcome}", if expect_accept { "accepted" } else { "rejected" }));
            } else if let Some(g) = expect_group.filter(|_| accepted) {
                if outcome["group"] != json!(g) {
                    failures.push(format!("{name}: expected group {g}, got {}", outcome["group"]));
                }
            }
            if let Some(want) = expect_pq.filter(|_| accepted) {
                if outcome["post_quantum_certificate"] != json!(want) {
                    failures.push(format!("{name}: unexpected certificate {}", outcome["server_signature"]));
                }
            }
            probes.insert(name.to_string(), outcome);
        }
        json!({"mode": self.mode.name(), "hybrid_supported": true, "probes": probes,
               "failures": failures, "verified": failures.is_empty()})
    }

    /// One in-memory handshake through the same Acceptor path the listeners use.
    fn probe(&self, trusted: &[CertificateDer<'static>], groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
             tls12_only: bool, classical_signatures_only: bool) -> Value {
        let mut client_provider = aws_lc_rs::default_provider();
        client_provider.kx_groups = groups;
        if tls12_only {
            // A real TLS-1.2-only client predates TLS 1.3 and ML-DSA: it offers
            // neither TLS 1.3 suites nor ML-DSA signatures. (rustls' own client
            // would still list both, which no legacy device does.)
            client_provider.cipher_suites.retain(|s| s.version() == &rustls::version::TLS12);
        }
        let mut roots = RootCertStore::empty();
        for cert in trusted {
            let _ = roots.add(cert.clone());
        }
        let versions: &[&rustls::SupportedProtocolVersion] =
            if tls12_only { &[&rustls::version::TLS12] } else { &[&rustls::version::TLS13] };
        let provider = Arc::new(client_provider);
        let builder = match ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions) {
            Ok(b) => b,
            Err(e) => return json!({"accepted": false, "error": e.to_string()}),
        };
        let config = if classical_signatures_only {
            let inner = match rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build() {
                Ok(v) => v,
                Err(e) => return json!({"accepted": false, "error": e.to_string()}),
            };
            builder.dangerous().with_custom_certificate_verifier(Arc::new(ClassicalOnly(inner))).with_no_client_auth()
        } else {
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        let mut client = match ClientConnection::new(Arc::new(config), ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into())) {
            Ok(c) => c,
            Err(e) => return json!({"accepted": false, "error": e.to_string()}),
        };
        let result = (|| -> Result<Value, String> {
            let mut acceptor = Acceptor::default();
            let (mut server, pq) = loop {
                let mut wire = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut wire).map_err(|e| e.to_string())?;
                }
                let mut rest = wire.as_slice();
                while !rest.is_empty() {
                    acceptor.read_tls(&mut rest).map_err(|e| e.to_string())?;
                }
                match acceptor.accept() {
                    Ok(Some(accepted)) => {
                        let offered = accepted.client_hello().signature_schemes().contains(&SignatureScheme::ML_DSA_65);
                        break (accepted.into_connection(self.config()).map_err(|(e, _)| e.to_string())?, offered);
                    }
                    Ok(None) => continue,
                    Err((e, _)) => return Err(e.to_string()),
                }
            };
            // read_tls consumes a bounded chunk per call: feed until the flight is drained
            // (an ML-DSA flight is ~10 KB).
            fn feed<D>(conn: &mut rustls::ConnectionCommon<D>, wire: &[u8]) -> Result<(), String> {
                let mut rest = wire;
                while !rest.is_empty() {
                    conn.read_tls(&mut rest).map_err(|e| e.to_string())?;
                    conn.process_new_packets().map_err(|e| e.to_string())?;
                }
                Ok(())
            }
            for _ in 0..32 {
                let mut wire = Vec::new();
                while server.wants_write() {
                    server.write_tls(&mut wire).map_err(|e| e.to_string())?;
                }
                feed(&mut client, &wire)?;
                let mut wire = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut wire).map_err(|e| e.to_string())?;
                }
                feed(&mut server, &wire)?;
                if !client.is_handshaking() && !server.is_handshaking() {
                    let pq = self.used_pq(pq, &server);
                    let info = ConnectionInfo::from_server(&server, pq, self.classical_signature);
                    return Ok(json!({"accepted": true, "version": info.version, "group": info.group,
                                     "server_signature": info.signature, "post_quantum_certificate": pq}));
                }
            }
            Err("handshake did not complete".into())
        })();
        result.unwrap_or_else(|e| json!({"accepted": false, "error": e}))
    }
}

/// A client that cannot verify ML-DSA (like today's Safari): it must get RSA.
#[derive(Debug)]
struct ClassicalOnly(Arc<rustls::client::WebPkiServerVerifier>);

impl ServerCertVerifier for ClassicalOnly {
    fn verify_server_cert(&self, ee: &CertificateDer<'_>, im: &[CertificateDer<'_>], name: &ServerName<'_>,
                          ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        self.0.verify_server_cert(ee, im, name, ocsp, now)
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes().into_iter()
            .filter(|s| !matches!(*s, SignatureScheme::ML_DSA_44 | SignatureScheme::ML_DSA_65 | SignatureScheme::ML_DSA_87))
            .collect()
    }
}

pub const RUSTLS_VERSION: &str = "0.23";

/// What /api/tls_status reports for one connection, in OpenSSL's naming.
#[derive(Clone, Debug)]
pub struct ConnectionInfo {
    pub version: Option<&'static str>,
    pub cipher: Option<String>,
    pub group: Option<String>,
    pub signature: &'static str,
    pub post_quantum_certificate: bool,
}

impl ConnectionInfo {
    pub fn from_server(conn: &rustls::ServerConnection, pq: bool, classical_signature: &'static str) -> Self {
        let version = conn.protocol_version().map(|v| match v {
            rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
            rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
            _ => "TLS",
        });
        let cipher = conn.negotiated_cipher_suite().map(|s| {
            let name = format!("{:?}", s.suite());
            match name.strip_prefix("TLS13_") {
                Some(rest) => format!("TLS_{rest}"),
                None => name,
            }
        });
        let group = conn.negotiated_key_exchange_group().map(|g| match format!("{:?}", g.name()).as_str() {
            "X25519" => "x25519".to_string(),
            other => other.to_string(),
        });
        ConnectionInfo {
            version,
            cipher,
            group,
            signature: if pq { "mldsa65" } else { classical_signature },
            post_quantum_certificate: pq,
        }
    }
}
