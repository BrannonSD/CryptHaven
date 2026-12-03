//! CryptHaven server, Rust port (preview).
//!
//! Serves the same zero-knowledge gallery and API as crypthaven_server.py from
//! one self-contained binary on Windows and Linux. The browser does all vault
//! cryptography; this process stores and serves ciphertext only.

mod api;
mod assets;
mod platform;
mod server;
mod tls;
mod util;
mod vault;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

const USAGE: &str = "CryptHaven server (Rust preview)

Usage: crypthaven [options]

  --vault-dir <path>     Vault folder (default: CRYPTHAVEN_VAULT_DIR or ~/Documents/CryptHaven Vault)
  --tls-mode <mode>      hybrid (default), strict or compat; also CRYPTHAVEN_TLS_MODE
  --loopback-only        Listen on 127.0.0.1 only (no LAN listeners)
  --no-browser           Don't open a browser on start
  --headless             Accepted for compatibility (this build has no GUI)
  --self-test            Prove every TLS mode in this binary, print a JSON report and exit
  --version              Print the version

Environment: CRYPTHAVEN_PORT (8080), CRYPTHAVEN_HTTPS_PORT (8443), CRYPTHAVEN_ALLOW_DOWNLOADS,
CRYPTHAVEN_ENABLE_SHUTDOWN, CRYPTHAVEN_MAX_UPLOAD_MB (128), CRYPTHAVEN_ALLOWED_HOSTS,
CRYPTHAVEN_TLS_DIR, CRYPTHAVEN_PQ_CERT=off";

fn env_flag(name: &str) -> bool {
    std::env::var(name).map(|v| v.eq_ignore_ascii_case("true")).unwrap_or(false)
}

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

fn pq_wanted() -> bool {
    !matches!(std::env::var("CRYPTHAVEN_PQ_CERT").unwrap_or_default().trim().to_ascii_lowercase().as_str(),
              "0" | "off" | "false" | "no")
}

/// Prove all three TLS modes with throwaway certificates (packaged self-test).
fn self_test() -> ExitCode {
    let dir = std::env::temp_dir().join(format!("crypthaven-selftest-{}", util::token_hex(6)));
    let result = (|| -> Result<serde_json::Value, String> {
        let store = tls::TlsStore::new(dir.join("tls")).map_err(|e| e.to_string())?;
        let scratch_vault = vault::Vault::new(&dir.join("vault"));
        let (classical, pq) = store.ensure("127.0.0.1", &[], &scratch_vault, true)?;
        let mut modes = serde_json::Map::new();
        for mode in [tls::Mode::Hybrid, tls::Mode::Strict, tls::Mode::Compat] {
            let report = match tls::Policy::build(mode, &classical, pq.as_ref()) {
                Ok(policy) => policy.status,
                Err(e) => serde_json::json!({"verified": false, "error": e}),
            };
            modes.insert(mode.name().into(), report);
        }
        let ok = modes.values().all(|r| r["verified"] == serde_json::json!(true));
        Ok(serde_json::json!({"version": VERSION, "tls": modes, "ok": ok}))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    match result {
        Ok(report) => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report["ok"] == serde_json::json!(true) { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => {
            eprintln!("self-test failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let mut vault_dir: Option<PathBuf> = None;
    let mut tls_mode_cli: Option<String> = None;
    let (mut no_browser, mut loopback_only, mut run_self_test) = (false, false, false);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault-dir" => vault_dir = args.next().map(PathBuf::from),
            "--tls-mode" => tls_mode_cli = args.next(),
            "--no-browser" => no_browser = true,
            "--loopback-only" => loopback_only = true,
            "--headless" => {}
            "--self-test" => run_self_test = true,
            "--version" => {
                println!("{VERSION}");
                return ExitCode::SUCCESS;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown argument {other:?}\n\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if run_self_test {
        return self_test();
    }
    let mode = match tls::resolve_mode(tls_mode_cli.as_deref(), std::env::var("CRYPTHAVEN_TLS_MODE").ok().as_deref()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };

    let lan: Vec<Ipv4Addr> = if loopback_only { Vec::new() } else { platform::lan_ipv4s() };
    let local_ip = lan.first().map(|ip| ip.to_string()).unwrap_or_else(|| "127.0.0.1".into());
    let vault_root = vault_dir.unwrap_or_else(platform::default_vault_dir);
    if let Err(e) = std::fs::create_dir_all(vault_root.join("data")) {
        eprintln!("Cannot use the vault folder {}: {e}", vault_root.display());
        return ExitCode::FAILURE;
    }
    let vault = vault::Vault::new(&vault_root);
    if let Err(e) = vault.recover_interrupted_migration() {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }

    let store = match tls::TlsStore::new(tls::TlsStore::default_dir()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Cannot create the TLS store: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (classical, pq) = match store.ensure(&local_ip, &lan, &vault, pq_wanted()) {
        Ok(ids) => ids,
        Err(e) => {
            eprintln!("TLS certificate error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let policy = match tls::Policy::build(mode, &classical, pq.as_ref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("HTTPS was not started: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut allowed: HashSet<String> = ["localhost", "127.0.0.1", "::1"].iter().map(|s| s.to_string()).collect();
    allowed.extend(lan.iter().map(|ip| ip.to_string()));
    if let Some(name) = platform::hostname() {
        allowed.extend([format!("{name}.local"), format!("{name}.lan"), name]);
    }
    if let Ok(extra) = std::env::var("CRYPTHAVEN_ALLOWED_HOSTS") {
        allowed.extend(extra.split(',').map(|h| h.trim().to_ascii_lowercase()).filter(|h| !h.is_empty()));
    }
    let settings = api::Settings {
        version: VERSION.to_string(),
        allow_downloads: env_flag("CRYPTHAVEN_ALLOW_DOWNLOADS"),
        enable_shutdown: env_flag("CRYPTHAVEN_ENABLE_SHUTDOWN"),
        max_upload_bytes: (env_num("CRYPTHAVEN_MAX_UPLOAD_MB", 128) * 1024 * 1024) as usize,
        allowed_hosts: allowed,
    };
    let summary = policy.summary();
    let certificate = classical.description.clone();
    let pq_note = pq.as_ref().map(|id| id.description.clone());
    let app = Arc::new(api::App::new(vault, assets::Assets::new(VERSION), policy, settings));
    app.start_scan();

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async move {
        let https_start = env_num("CRYPTHAVEN_HTTPS_PORT", 8443) as u16;
        let http_start = env_num("CRYPTHAVEN_PORT", 8080) as u16;
        let bind_all = |port: u16| -> Option<Vec<TcpListener>> {
            let mut listeners = vec![server::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)).ok()?];
            for ip in &lan {
                match server::bind(SocketAddr::new(IpAddr::V4(*ip), port)) {
                    Ok(l) => listeners.push(l),
                    Err(e) => eprintln!("LAN listener notice for {ip}:{port}: {e}"),
                }
            }
            Some(listeners)
        };
        let pick = |start: u16| (start..start.saturating_add(20)).find_map(|p| bind_all(p).map(|l| (p, l)));
        let Some((https_port, https)) = pick(https_start) else {
            eprintln!("Could not bind HTTPS to any port between {https_start} and {}.", https_start + 20);
            return ExitCode::FAILURE;
        };
        let Some((http_port, http)) = pick(http_start) else {
            eprintln!("Could not bind HTTP to any port between {http_start} and {}.", http_start + 20);
            return ExitCode::FAILURE;
        };
        let slots = Arc::new(Semaphore::new(server::MAX_CONCURRENT_CONNECTIONS));
        for listener in https {
            tokio::spawn(server::https_loop(app.clone(), listener, slots.clone()));
        }
        let mut redirect_hosts: Vec<String> = vec!["localhost".into(), "127.0.0.1".into()];
        redirect_hosts.extend(lan.iter().map(|ip| ip.to_string()));
        let redirect_hosts = Arc::new(redirect_hosts);
        for listener in http {
            tokio::spawn(server::redirect_loop(listener, https_port, redirect_hosts.clone(), local_ip.clone(), slots.clone()));
        }

        println!("=======================================================================");
        println!("CryptHaven {VERSION} (Rust server preview)");
        if lan.is_empty() {
            println!("  LAN Access:   none (loopback only or no private network found)");
        }
        for ip in &lan {
            println!("  LAN Access:   https://{ip}:{https_port} (HTTP redirect: {http_port})");
        }
        println!("  Local Access: https://127.0.0.1:{https_port}");
        println!("  TLS Policy:   {summary}");
        println!("  Certificate:  {certificate}");
        if let Some(note) = pq_note {
            println!("  PQ cert:      {note}");
        }
        println!("  TLS store:    {}", store.dir().display());
        println!("  Vault:        {}", app.vault.root.display());
        println!("=======================================================================");
        if !no_browser {
            platform::open_browser(&format!("https://127.0.0.1:{https_port}"));
        }
        let _ = tokio::signal::ctrl_c().await;
        println!("Server stopped.");
        ExitCode::SUCCESS
    })
}
