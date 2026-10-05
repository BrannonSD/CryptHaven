$ErrorActionPreference='Stop'
$state=Get-Content -LiteralPath 'O:\CryptHaven-remote-runtime\processes.json' -Raw | ConvertFrom-Json
$server=Get-CimInstance Win32_Process -Filter "ProcessId = $($state.server_pid)"
if($server -and $server.Name -eq 'python.exe' -and $server.CommandLine -like '*CryptHaven-remote-browser*server.py*') {Stop-Process -Id $state.server_pid}
$tunnel=Get-CimInstance Win32_Process -Filter "ProcessId = $($state.tunnel_pid)"
if($tunnel -and $tunnel.Name -eq 'cloudflared.exe' -and $tunnel.CommandLine -like "*http://127.0.0.1:$($state.port)*") {Stop-Process -Id $state.tunnel_pid}
Write-Output 'Recorded temporary remote processes stopped.'
