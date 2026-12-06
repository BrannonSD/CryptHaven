<#
.SYNOPSIS
  Start, stop and check remote access to a CryptHaven vault through Cloudflare
  Tunnel + Access, and make verified backups.

.DESCRIPTION
  One-time:  remote_vault.ps1 init   -Server <CryptHaven EXE> -Hostname <host> -TokenFile <file> [-Vault <path>]
  Everyday:  remote_vault.ps1 start  [-Vault <path>] [-LanToo]
             remote_vault.ps1 status
             remote_vault.ps1 stop
  Backups:   remote_vault.ps1 backup [-Vault <path>] -To 'G:\My Drive' [-ReplaceOld]

  start refuses to run unless everything checks out:
  - the folder is a vault;
  - no other CryptHaven is running;
  - the tunnel port is free;
  - the token is present.
  On a vault's first run with this version, the one-time sign-in setup must happen
  on this PC, so start opens the local page and waits for it.
  start then confirms the public address answers with Cloudflare Access's login.
  If it ever serves anything else, start shuts both processes down again (fail closed).

  Settings, the tunnel token, logs and a copy of the server EXE live in
  %LOCALAPPDATA%\CryptHaven\remote (override with -StateDir). See docs/REMOTE_ACCESS.md.
#>
param(
    [Parameter(Position = 0, Mandatory)][ValidateSet('init', 'start', 'stop', 'status', 'backup')][string]$Command,
    [string]$Vault,
    [string]$Server,
    [string]$Hostname,
    [string]$TokenFile,
    [string]$To,
    [switch]$ReplaceOld,
    [switch]$LanToo,
    [switch]$NoBrowser,
    [int]$FirstUnlockMinutes = 15,
    [string]$StateDir = (Join-Path $env:LOCALAPPDATA 'CryptHaven\remote'),
    # Testing only: run the server with a separate config/TLS-store folder.
    [string]$ConfigDir
)
#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
# PowerShell variable names are case-insensitive: never reuse a parameter name ($Server, $Vault, ...) for a local.
$StateDir = [IO.Path]::GetFullPath($StateDir).TrimEnd('\')
$ConfigPath = Join-Path $StateDir 'config.json'
$TokenPath = Join-Path $StateDir 'tunnel.token'
$OriginCert = Join-Path $StateDir 'origin.pem'

function Say([string]$text, [string]$color = 'Gray') { Write-Host $text -ForegroundColor $color }
function Fail([string]$text) { Write-Host "✗ $text" -ForegroundColor Red; exit 1 }
function Ok([string]$text) { Write-Host "✓ $text" -ForegroundColor Green }

function Get-Config {
    if (-not (Test-Path $ConfigPath)) { Fail "Not set up yet. Run: remote_vault.ps1 init -Server <exe> -Hostname <host> -TokenFile <file>" }
    Get-Content $ConfigPath -Raw | ConvertFrom-Json
}

function Protect-File([string]$path) {
    # Owner-only: the current user gets full control, inheritance removed.
    & icacls $path /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
}

function Get-VaultState([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { return 'missing' }
    $has = { param($n) Test-Path -LiteralPath (Join-Path $path $n) }
    if ((& $has 'vault_index.json') -and (& $has 'vault_key_envelope.json')) { return 'v3' }
    if ((& $has 'vault_index.json') -and (& $has 'vault_salt.bin') -and (& $has 'vault_dek.bin')) { return 'v2' }
    if ((& $has 'vault_index.json') -and (& $has 'vault_salt.bin')) { return 'v1' }
    if (-not (Get-ChildItem -LiteralPath $path -Force | Select-Object -First 1)) { return 'empty' }
    return 'other'
}

function Get-CryptHavenProcesses {
    Get-CimInstance Win32_Process | Where-Object {
        ($_.Name -like 'CryptHaven*.exe') -or ($_.CommandLine -match 'crypthaven_server\.py')
    }
}

function Get-Ours([ValidateSet('server', 'cloudflared')][string]$kind) {
    # Processes this script started, found by executable path and command line,
    # never by process ID alone: Windows reuses IDs, and other programs (T3 Code,
    # for one) run cloudflared tunnels of their own.
    $logs = [regex]::Escape((Join-Path $StateDir 'logs\'))
    $exe = Join-Path $StateDir 'bin\CryptHaven.exe'
    @(Get-CimInstance Win32_Process | Where-Object {
        $cl = "$($_.CommandLine)"
        if ($kind -eq 'cloudflared') { $_.Name -eq 'cloudflared.exe' -and $cl -match "${logs}cloudflared-" }
        else { $_.ExecutablePath -eq $exe -or ($_.Name -eq 'cmd.exe' -and $cl -match "${logs}server-") }
    })
}

function Stop-Ours([string]$kind) {
    $procs = Get-Ours $kind
    foreach ($p in $procs) { & taskkill /PID $p.ProcessId /T /F 2>&1 | Out-Null }
    for ($i = 0; $i -lt 20 -and (Get-Ours $kind); $i++) { Start-Sleep -Milliseconds 250 }
    $left = Get-Ours $kind
    if ($left) { Say "! Could not stop $kind (pid $(@($left.ProcessId) -join ', ')). End it in Task Manager." Red }
    return [bool]$procs
}

function Get-VaultArg($proc) {
    if ("$($proc.CommandLine)" -match '--vault-dir\s+"([^"]+)"') { $Matches[1] } else { '?' }
}

function Test-Listening([int]$port) {
    [bool](Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort $port -State Listen -ErrorAction SilentlyContinue)
}

function Get-PublicAnswer([string]$hostName) {
    # First response only (no redirect following): Access must answer with its login redirect.
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(20)
    try {
        $r = $client.GetAsync("https://$hostName/").GetAwaiter().GetResult()
        return @{ Status = [int]$r.StatusCode; Location = "$($r.Headers.Location)" }
    } catch {
        return @{ Status = 0; Location = ''; Error = $_.Exception.InnerException.Message }
    } finally { $client.Dispose() }
}

function Stop-All {
    # The tunnel first, so nothing new arrives while the server shuts down.
    $a = Stop-Ours 'cloudflared'; $b = Stop-Ours 'server'
    return ($a -or $b)
}

switch ($Command) {
    'init' {
        New-Item -ItemType Directory -Force $StateDir, (Join-Path $StateDir 'logs'), (Join-Path $StateDir 'bin') | Out-Null
        $old = if (Test-Path $ConfigPath) { Get-Content $ConfigPath -Raw | ConvertFrom-Json } else { $null }
        if (-not $Hostname) { $Hostname = $old.hostname }
        if (-not $Hostname) { Fail '-Hostname is required (the public name behind Cloudflare Access).' }
        $serverPath = if ($old) { $old.server } else { $null }
        if ($Server) {
            if (-not (Test-Path -LiteralPath $Server)) { Fail "Server EXE not found: $Server" }
            $serverPath = Join-Path $StateDir 'bin\CryptHaven.exe'
            # --tunnel-port arrived in 0.3.4 (read the EXE's version resource; don't run it).
            $ver = (Get-Item -LiteralPath $Server).VersionInfo.ProductVersion   # e.g. "0.3.4-alpha"
            $semver = if ("$ver" -match '(\d+)\.(\d+)\.(\d+)') { [version]"$($Matches[1]).$($Matches[2]).$($Matches[3])" } else { $null }
            if (-not $semver -or $semver -lt [version]'0.3.4') {
                Fail "That CryptHaven build ($ver) predates remote access. Use v0.3.4-alpha or newer."
            }
            Copy-Item -LiteralPath $Server -Destination $serverPath -Force
        }
        if (-not $serverPath) { Fail '-Server is required on first init (a CryptHaven EXE, v0.3.4-alpha or newer).' }
        if ($TokenFile) {
            $token = (Get-Content -LiteralPath $TokenFile -Raw).Trim()
            if ($token.Length -lt 100 -or $token -match '\s') { Fail 'That does not look like a Cloudflare tunnel token.' }
            Set-Content -LiteralPath $TokenPath -Value $token -NoNewline
            Protect-File $TokenPath
        }
        if (-not (Test-Path $TokenPath)) { Fail '-TokenFile is required on first init (the Cloudflare tunnel token).' }
        $cloudflared = @("${env:ProgramFiles(x86)}\cloudflared\cloudflared.exe", "$env:ProgramFiles\cloudflared\cloudflared.exe") |
            Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $cloudflared) { Fail 'cloudflared is not installed (winget install Cloudflare.cloudflared).' }
        $config = [ordered]@{
            hostname    = $Hostname
            server      = $serverPath
            serverSha256 = (Get-FileHash $serverPath -Algorithm SHA256).Hash.ToLower()
            cloudflared = $cloudflared
            vault       = if ($Vault) { (Resolve-Path -LiteralPath $Vault).Path } elseif ($old) { $old.vault } else { $null }
            httpsPort   = 8443
            httpPort    = 8080
            tunnelPort  = 39444
        }
        $config | ConvertTo-Json | Set-Content $ConfigPath
        # Copy this script beside its settings, with double-click launchers.
        $self = Join-Path $StateDir 'remote_vault.ps1'
        if ($PSCommandPath -ne $self) { Copy-Item -LiteralPath $PSCommandPath -Destination $self -Force }
        foreach ($c in 'start', 'status', 'stop') {
            $title = (Get-Culture).TextInfo.ToTitleCase($c)
            Set-Content -LiteralPath (Join-Path $StateDir "$title CryptHaven remote access.cmd") -Encoding ascii -Value @"
@echo off
where pwsh >nul 2>nul || (echo PowerShell 7 is required: winget install Microsoft.PowerShell & pause & exit /b 1)
pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0remote_vault.ps1" $c
pause
"@
        }
        Ok "Set up in $StateDir"
        Say "  Public address: https://$Hostname"
        Say "  Server:         $serverPath (sha256 $($config.serverSha256.Substring(0, 16))…)"
        Say "  Default vault:  $($config.vault)"
        Say "  The tunnel's origin rule must use caPool = $OriginCert and service https://127.0.0.1:$($config.tunnelPort)."
    }

    'start' {
        $cfg = Get-Config
        $vaultPath = if ($Vault) { $Vault } else { $cfg.vault }
        if (-not $vaultPath) { Fail 'No vault given and no default vault set (use -Vault).' }
        # No trailing backslash: `"O:\vault\"` would end the argument with an escaped quote.
        $vaultPath = [IO.Path]::GetFullPath($vaultPath).TrimEnd('\')
        if ($vaultPath -match '^[A-Za-z]:$') { $vaultPath += '\.' }
        $state = Get-VaultState $vaultPath
        switch ($state) {
            'missing' { Fail "Vault folder not found: $vaultPath (is the drive connected?)" }
            'empty'   { Fail "That folder is empty. Create the vault on this PC first (open CryptHaven normally); remote access never creates vaults." }
            'other'   { Fail "That folder is not a CryptHaven vault: $vaultPath" }
            'v1'      { Fail "That vault uses the original v1 (Fernet) format, which CryptHaven no longer opens: $vaultPath" }
        }
        # A vault that stores large files (key envelope version 2) opens only in 0.3.5 or newer.
        $envelopeVersion = try { [int](Get-Content -LiteralPath (Join-Path $vaultPath 'vault_key_envelope.json') -Raw | ConvertFrom-Json).version } catch { 1 }
        if ($envelopeVersion -ge 2) {
            $ver = (Get-Item -LiteralPath $cfg.server).VersionInfo.ProductVersion
            $semver = if ("$ver" -match '(\d+)\.(\d+)\.(\d+)') { [version]"$($Matches[1]).$($Matches[2]).$($Matches[3])" } else { $null }
            if (-not $semver -or $semver -lt [version]'0.3.5') {
                Fail "This vault stores large files and opens only in CryptHaven 0.3.5 or newer, but the launcher has $ver. Run: init -Server <newer CryptHaven EXE>"
            }
        }
        Ok "Vault $vaultPath ($state)"
        if (Test-Path -LiteralPath (Join-Path $vaultPath 'vault_migration.json')) {
            Say '  A migration journal is present; the server finishes or rolls it back on start.' Yellow
        }
        $running = Get-CryptHavenProcesses
        if ($running) { Fail "CryptHaven is already running (pid $(@($running.ProcessId) -join ', ')). Close it or run: remote_vault.ps1 stop" }
        if (Get-Ours 'cloudflared') { Fail 'A tunnel from an earlier start is still running. Run: remote_vault.ps1 stop' }
        if (Test-Listening $cfg.tunnelPort) { Fail "Port $($cfg.tunnelPort) on 127.0.0.1 is in use by another program." }
        foreach ($p in $cfg.server, $cfg.cloudflared, $TokenPath) { if (-not (Test-Path -LiteralPath $p)) { Fail "Missing: $p (run init again)" } }
        if ((Get-FileHash $cfg.server -Algorithm SHA256).Hash.ToLower() -ne $cfg.serverSha256) { Fail "The server EXE changed since init: $($cfg.server)" }
        Ok 'Pre-flight checks passed'

        $logs = Join-Path $StateDir 'logs'
        New-Item -ItemType Directory -Force $logs | Out-Null
        $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        $outLog = "$logs\server-$stamp.out.log"; $errLog = "$logs\server-$stamp.err.log"
        $exeArgs = "--vault-dir `"$vaultPath`" --no-browser --tunnel-port $($cfg.tunnelPort)"
        if (-not $LanToo) { $exeArgs += ' --loopback-only' }
        # Both processes start detached, through the shell: they inherit none of this
        # window's handles, so this script returns at once and closing its window
        # leaves them running. cmd's only job is writing the server's output to the logs.
        $cmdLine = "/d /c `"`"$($cfg.server)`" $exeArgs 1>`"$outLog`" 2>`"$errLog`"`""
        if ($cmdLine.Contains('%')) { Fail "Paths containing % are not supported: $vaultPath / $StateDir" }
        $saved = @{}
        foreach ($k in 'CRYPTHAVEN_ALLOWED_HOSTS', 'CRYPTHAVEN_HTTPS_PORT', 'CRYPTHAVEN_PORT', 'PYTHONUNBUFFERED', 'APPDATA') { $saved[$k] = [Environment]::GetEnvironmentVariable($k) }
        $env:CRYPTHAVEN_ALLOWED_HOSTS = $cfg.hostname; $env:CRYPTHAVEN_HTTPS_PORT = "$($cfg.httpsPort)"; $env:CRYPTHAVEN_PORT = "$($cfg.httpPort)"; $env:PYTHONUNBUFFERED = '1'
        if ($ConfigDir) { $env:APPDATA = $ConfigDir }
        try { $serverProc = Start-Process -FilePath $env:ComSpec -ArgumentList $cmdLine -PassThru -WindowStyle Hidden }
        finally { foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } }
        $deadline = (Get-Date).AddSeconds(90)
        while (-not (Test-Listening $cfg.tunnelPort)) {
            if ($serverProc.HasExited) { Get-Content $outLog, $errLog -Tail 15 -ErrorAction SilentlyContinue; Stop-All | Out-Null; Fail 'The server stopped during start-up (log above).' }
            if ((Get-Date) -gt $deadline) { Stop-All | Out-Null; Fail 'The server did not open its tunnel listener in 90 s.' }
            Start-Sleep -Milliseconds 300
        }
        $pids = @(Get-Ours 'server' | Where-Object Name -ne 'cmd.exe').ProcessId -join ', '
        Ok "Server running (pid $pids), tunnel listener on 127.0.0.1:$($cfg.tunnelPort)"

        # First run of this version on a vault: sign-in setup is deliberately PC-only.
        if (-not (Test-Path -LiteralPath (Join-Path $vaultPath 'vault_auth.json'))) {
            $banner = Get-Content $outLog -ErrorAction SilentlyContinue | Select-String 'Local Access:\s+(https://\S+)' | Select-Object -First 1
            $local = if ($banner) { $banner.Matches[0].Groups[1].Value } else { "https://127.0.0.1:$($cfg.httpsPort)" }
            Say "This vault needs its one-time sign-in setup, which only works on this PC." Yellow
            Say "Unlock it once at $local (waiting up to $FirstUnlockMinutes min)…" Yellow
            if (-not $NoBrowser) { Start-Process $local }
            $until = (Get-Date).AddMinutes($FirstUnlockMinutes)
            while (-not (Test-Path -LiteralPath (Join-Path $vaultPath 'vault_auth.json'))) {
                if ((Get-Date) -gt $until -or $serverProc.HasExited) { Stop-All | Out-Null; Fail 'First unlock did not happen; stopped again. Run start when you are at the PC.' }
                Start-Sleep -Seconds 2
            }
            Ok 'Sign-in setup completed on this PC'
        }

        # cloudflared verifies the server's certificate against this copy (tunnel caPool).
        $tlsDir = Join-Path $(if ($ConfigDir) { $ConfigDir } else { $env:APPDATA }) 'CryptHaven\tls'
        if (-not (Test-Path "$tlsDir\server_cert.pem")) { Stop-All | Out-Null; Fail "Server certificate not found in $tlsDir" }
        Copy-Item "$tlsDir\server_cert.pem" $OriginCert -Force

        $cfLog = "$logs\cloudflared-$stamp.log"
        $tokenValue = (Get-Content -LiteralPath $TokenPath -Raw).Trim()
        $attempts = @(
            @{ Args = @('tunnel', '--no-autoupdate', '--protocol', 'quic', '--post-quantum', '--loglevel', 'info', '--logfile', "`"$cfLog`"", 'run'); Pq = $true },
            @{ Args = @('tunnel', '--no-autoupdate', '--protocol', 'http2', '--loglevel', 'info', '--logfile', "`"$cfLog`"", 'run'); Pq = $false }
        )
        $connected = $false
        foreach ($attempt in $attempts) {
            # Detached like the server; --logfile captures its output. The token goes
            # through the environment, never the command line.
            $env:TUNNEL_TOKEN = $tokenValue
            try { $cf = Start-Process -FilePath $cfg.cloudflared -ArgumentList ($attempt.Args -join ' ') -PassThru -WindowStyle Hidden }
            finally { Remove-Item Env:\TUNNEL_TOKEN }
            $until = (Get-Date).AddSeconds(40)
            while ((Get-Date) -lt $until -and -not $cf.HasExited) {
                if ((Get-Content $cfLog -ErrorAction SilentlyContinue) -match 'Registered tunnel connection') { $connected = $true; break }
                Start-Sleep -Milliseconds 500
            }
            if ($connected) {
                if ($attempt.Pq) { Ok 'Tunnel connected (QUIC, post-quantum key agreement only)' }
                else { Say '! Tunnel connected over HTTP/2: this network blocks QUIC, so the PC-to-Cloudflare leg uses classical key exchange.' Yellow }
                break
            }
            Stop-Ours 'cloudflared' | Out-Null
        }
        if (-not $connected) { Stop-All | Out-Null; Fail "The tunnel could not connect to Cloudflare (see $cfLog)." }

        # Fail closed: the public address must answer with Access's login, never with the vault.
        $answer = $null
        for ($i = 0; $i -lt 15; $i++) {
            $answer = Get-PublicAnswer $cfg.hostname
            if ($answer.Status -in 301, 302, 303, 307, 308 -and $answer.Location -match '^https://[a-z0-9-]+\.cloudflareaccess\.com/') { break }
            if ($answer.Status -ge 200 -and $answer.Status -lt 300) {
                Stop-All | Out-Null
                Fail "SECURITY: https://$($cfg.hostname) answered without Cloudflare Access. Both processes were stopped. Fix the Access application before starting again."
            }
            Start-Sleep -Seconds 2
        }
        if (-not ($answer.Location -match 'cloudflareaccess\.com')) { Stop-All | Out-Null; Fail "Could not confirm Cloudflare Access in front (last answer: $($answer.Status) $($answer.Error)). Stopped." }
        Ok 'Cloudflare Access is in front (unauthenticated visitors only get the login page)'
        Say ''
        Say "Ready: https://$($cfg.hostname)" Cyan
        Say '  1. Open it on your phone and enter the code Cloudflare emails you.'
        Say '  2. Unlock with your vault password.'
        Say "  Stop with: remote_vault.ps1 stop   (logs: $logs)"
    }

    'stop' {
        if (Stop-All) { Ok 'Remote access stopped (tunnel and server).' } else { Say 'Nothing was running.' }
    }

    'status' {
        $cfg = Get-Config
        $srv = @(Get-Ours 'server' | Where-Object Name -ne 'cmd.exe')
        if ($srv) { Ok "Server running (pid $($srv.ProcessId -join ', ')), vault $(Get-VaultArg $srv[0])" } else { Say '  Server not running' }
        $tun = @(Get-Ours 'cloudflared')
        if ($tun) { Ok "Tunnel running (pid $($tun.ProcessId -join ', '))" } else { Say '  Tunnel not running' }
        $answer = Get-PublicAnswer $cfg.hostname
        $gate = if ($answer.Location -match 'cloudflareaccess\.com') { 'Access login (protected)' } else { "status $($answer.Status)" }
        if (-not $tun) { $gate += '; the tunnel is down, so signing in leads to a Cloudflare error page' }
        Say "  https://$($cfg.hostname) -> $gate"
        Say "  Default vault: $($cfg.vault)"
    }

    'backup' {
        $vaultPath = if ($Vault) { $Vault } else { (Get-Config).vault }
        if (-not $To) { Fail "-To is required, e.g. -To 'G:\My Drive'" }
        $vaultPath = [IO.Path]::GetFullPath($vaultPath)
        if ((Get-VaultState $vaultPath) -notin 'v1', 'v2', 'v3') { Fail "Not a vault: $vaultPath" }
        if (Get-CryptHavenProcesses) { Fail 'CryptHaven is running; stop it first so the backup is consistent.' }
        if (-not (Test-Path -LiteralPath $To)) { Fail "Backup location not found: $To" }
        $base = "$(Split-Path $vaultPath -Leaf)_backup_$(Get-Date -Format 'ddMMyy')"
        $dest = Join-Path $To $base; $n = 2
        while (Test-Path -LiteralPath $dest) { $dest = Join-Path $To "$base-$n"; $n++ }
        Say "Copying $vaultPath -> $dest"
        & robocopy $vaultPath $dest /E /COPY:DAT /DCOPY:T /R:2 /W:2 /NFL /NDL /NP /NJH /NJS | Out-Null
        if ($LASTEXITCODE -ge 8) { Fail "Copy failed (robocopy exit $LASTEXITCODE)." }
        $files = Get-ChildItem -LiteralPath $vaultPath -Recurse -File -Force
        $bad = 0
        foreach ($f in $files) {
            $copy = Join-Path $dest $f.FullName.Substring($vaultPath.Length)
            if (-not (Test-Path -LiteralPath $copy) -or
                (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash) { $bad++ }
        }
        if ($bad) { Fail "$bad file(s) did not verify; the old backups were kept. Check $dest." }
        Ok "Backup verified: $($files.Count) files identical by SHA-256 -> $dest"
        if ($ReplaceOld) {
            $prefix = "$(Split-Path $vaultPath -Leaf)_backup_"
            Get-ChildItem -LiteralPath $To -Directory | Where-Object {
                $_.Name.StartsWith($prefix) -and $_.FullName -ne $dest -and (Test-Path -LiteralPath (Join-Path $_.FullName 'vault_index.json'))
            } | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force; Ok "Removed older backup $($_.Name)" }
        }
    }
}
