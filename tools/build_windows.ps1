<#
.SYNOPSIS
  Local, reproducible build of the CryptHaven one-file Windows executable.

.DESCRIPTION
  Uses the official python.org Python build pinned below (it bundles OpenSSL 3.5,
  which provides X25519MLKEM768, and Python 3.15's SSLContext.set_groups()).
  The package is checked against its published SHA-256 and the Python Software
  Foundation Authenticode signature, then used from an isolated, git-ignored
  .toolchain folder: nothing is installed system-wide and PATH is not changed.

  Steps: fetch/verify Python, create a venv, install pinned wheels only, check the
  TLS runtime, run PyInstaller with CryptHaven.spec, run the packaged self-test
  (Tk, AES-GCM tamper detection, and every TLS mode's handshake probes inside the
  frozen EXE), then write the EXE's SHA-256 next to it.

  This script never signs, tags, uploads or publishes anything.
#>
param(
    [string]$PythonVersion = '3.15.2',
    [string]$PythonZipSha256 = 'd6da9c33a32cf111e1d52b91392c83ea6a808545b646e0557f66cb6d9ee76785'
)
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$toolchain = Join-Path $repo '.toolchain'
$pythonDir = Join-Path $toolchain "python-$PythonVersion-amd64"
$venv = Join-Path $toolchain "venv-py$($PythonVersion.Split('.')[0..1] -join '')"
$venvPython = Join-Path $venv 'Scripts\python.exe'
New-Item -ItemType Directory -Force -Path $toolchain | Out-Null

if (-not (Test-Path -LiteralPath (Join-Path $pythonDir 'python.exe'))) {
    $zip = Join-Path $toolchain "python-$PythonVersion-amd64.zip"
    Invoke-WebRequest -Uri "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-amd64.zip" -OutFile $zip
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
    if ($actual -ne $PythonZipSha256) { throw "Python package SHA-256 mismatch: $actual" }
    Expand-Archive -LiteralPath $zip -DestinationPath $pythonDir
}

foreach ($relative in 'python.exe', 'DLLs\_ssl.pyd', 'DLLs\libssl-3.dll', 'DLLs\libcrypto-3.dll') {
    $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $pythonDir $relative)
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Python Software Foundation') {
        throw "Unexpected signature on ${relative}: $($signature.Status) $($signature.SignerCertificate.Subject)"
    }
}

if (-not (Test-Path -LiteralPath $venvPython)) {
    & (Join-Path $pythonDir 'python.exe') -m venv $venv
    if ($LASTEXITCODE) { throw 'venv creation failed' }
}
& $venvPython -m pip install --disable-pip-version-check --only-binary=:all: `
    -r (Join-Path $repo 'requirements.txt') -r (Join-Path $repo 'requirements-build.txt')
if ($LASTEXITCODE) { throw 'dependency installation failed' }

& $venvPython -I -c @'
import ssl, sys
assert ssl.OPENSSL_VERSION_INFO >= (3, 5), ssl.OPENSSL_VERSION
assert hasattr(ssl.SSLContext, "set_groups") and hasattr(ssl.SSLSocket, "group"), sys.version
ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).set_groups("X25519MLKEM768")
print("Build runtime:", sys.version.split()[0], ssl.OPENSSL_VERSION)
'@
if ($LASTEXITCODE) { throw 'build runtime cannot provide X25519MLKEM768' }

Push-Location $repo
try {
    & $venvPython -m PyInstaller --noconfirm --clean --distpath dist --workpath build\pyinstaller CryptHaven.spec
    if ($LASTEXITCODE) { throw 'PyInstaller failed' }
} finally {
    Pop-Location
}

$name = (Select-String -LiteralPath (Join-Path $repo 'CryptHaven.spec') -Pattern "name='([^']+)'").Matches[0].Groups[1].Value
$exe = Join-Path $repo "dist\$name.exe"
$report = Join-Path $repo "dist\$name.self-test.json"
$process = Start-Process -FilePath $exe -ArgumentList '--self-test', '--self-test-report', "`"$report`"" -Wait -PassThru
$selfTest = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
if ($process.ExitCode -ne 0 -or -not $selfTest.ok) { throw "Packaged self-test failed; see $report" }
Write-Output "Packaged runtime: $($selfTest.openssl); TLS self-test passed for hybrid, strict and compat"

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash.ToLowerInvariant()
Set-Content -LiteralPath "$exe.sha256" -Value "$hash  $name.exe" -Encoding ascii
Write-Output "$hash  $exe"
