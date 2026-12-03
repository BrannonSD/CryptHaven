//! Operating-system specifics, kept behind one small interface so the rest of
//! the server is identical on Windows and Linux.

use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Per-user configuration directory (same locations as the Python server).
/// Windows: %APPDATA%\CryptHaven. Elsewhere: ~/.config/CryptHaven.
pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("CryptHaven");
        }
    }
    // XDG Base Directory spec; ~/.config when unset (same as the Python server).
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("CryptHaven")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_vault_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CRYPTHAVEN_VAULT_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(windows) {
        home_dir().join("Documents").join("CryptHaven Vault")
    } else {
        home_dir().join("CryptHaven Vault")
    }
}

pub fn hostname() -> Option<String> {
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").ok().map(|n| n.to_lowercase())
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .or_else(|_| std::fs::read_to_string("/etc/hostname"))
            .ok()
            .map(|n| n.trim().to_lowercase())
            .filter(|n| !n.is_empty())
    }
}

fn is_rfc1918(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// Private LAN IPv4 addresses (RFC 1918 only: VPN/CGNAT ranges such as
/// Cloudflare WARP's 100.64.0.0/10, link-local and loopback are excluded).
pub fn lan_ipv4s() -> Vec<Ipv4Addr> {
    let mut found: Vec<Ipv4Addr> = Vec::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for iface in interfaces {
            if let IpAddr::V4(v4) = iface.ip() {
                if !iface.is_loopback() && is_rfc1918(v4) {
                    found.push(v4);
                }
            }
        }
    }
    // Route-derived fallback (no packet is sent by connect() on UDP).
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(IpAddr::V4(v4)) = sock.local_addr().map(|a| a.ip()) {
                if is_rfc1918(v4) {
                    found.push(v4);
                }
            }
        }
    }
    found.sort_by_key(|ip| u32::from(*ip));
    found.dedup();
    found
}

/// Free bytes available to this user on the volume holding `path`.
pub fn free_disk_bytes(path: &Path) -> u64 {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut free = 0u64;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut())
        };
        if ok != 0 { free } else { 0 }
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return 0 };
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut stat) } == 0 {
            (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64)
        } else {
            0
        }
    }
}

/// Retry an operation that Windows refused because another handle (antivirus,
/// backup tools, a short header read) briefly has the file open.
pub fn retry_sharing<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut delay = Duration::from_millis(10);
    for attempt in 0..12 {
        match op() {
            Err(e) if cfg!(windows) && e.kind() == io::ErrorKind::PermissionDenied && attempt < 11 => {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(400));
            }
            other => return other,
        }
    }
    unreachable!()
}

/// Durably replace one file without exposing a partially written destination.
pub fn atomic_write(path: &Path, data: &[u8], private: bool) -> io::Result<()> {
    use std::io::Write;
    let parent = path.parent().ok_or_else(|| io::Error::other("no parent directory"))?;
    std::fs::create_dir_all(parent)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let temp = parent.join(format!(".{name}.{}.tmp", crate::util::token_hex(6)));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if private { 0o600 } else { 0o644 });
        }
        #[cfg(windows)]
        let _ = private;
        let mut file = options.open(&temp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        retry_sharing(|| std::fs::rename(&temp, path))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

// ── Secret protection for the TLS key passphrase ─────────────────────────
// Windows: DPAPI bound to the current user (byte-compatible with the Python
// server, same entropy). Elsewhere: the file is created 0600 and holds the
// passphrase as-is, exactly like the Python server on Linux.

#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"CryptHaven TLS server key v1";

pub fn protect_secret(secret: &[u8]) -> io::Result<Vec<u8>> {
    #[cfg(windows)]
    {
        dpapi(secret, true)
    }
    #[cfg(not(windows))]
    {
        Ok(secret.to_vec())
    }
}

pub fn unprotect_secret(stored: &[u8]) -> io::Result<Vec<u8>> {
    #[cfg(windows)]
    {
        dpapi(stored, false)
    }
    #[cfg(not(windows))]
    {
        Ok(stored.to_vec())
    }
}

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData,
    };
    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let entropy = CRYPT_INTEGER_BLOB { cbData: DPAPI_ENTROPY.len() as u32, pbData: DPAPI_ENTROPY.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let description: Vec<u16> = "CryptHaven TLS".encode_utf16().chain(Some(0)).collect();
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, description.as_ptr(), &entropy, std::ptr::null(), std::ptr::null(),
                             CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(),
                               CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let bytes = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe { LocalFree(output.pbData as _) };
    Ok(bytes)
}

/// Start an OS shutdown in a few seconds (the "Shut down this PC" action).
pub fn request_shutdown() -> io::Result<()> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        std::process::Command::new(root.join("System32").join("shutdown.exe")).args(["/s", "/t", "5"]).spawn()?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("systemctl").arg("poweroff").spawn()?;
        Ok(())
    }
}

/// Open a URL in the user's default browser.
pub fn open_browser(url: &str) {
    #[cfg(windows)]
    let result = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn();
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let result = std::process::Command::new("xdg-open").arg(url).spawn();
    if let Err(e) = result {
        eprintln!("Could not open a browser ({e}). Open {url} yourself.");
    }
}
