$ErrorActionPreference='Stop'
$runtime='O:\CryptHaven-remote-runtime'
$statePath="$runtime\processes.json"
if(Test-Path -LiteralPath $statePath){
  $state=Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
  foreach($id in @($state.server_pid,$state.tunnel_pid)){
    if(Get-Process -Id $id -ErrorAction SilentlyContinue){throw 'A recorded remote process is still running. Stop it before relaunching.'}
  }
}
$launch=& "$PSScriptRoot\launch.ps1" | ConvertFrom-Json
@{server_pid=$launch.server_pid;tunnel_pid=$launch.tunnel_pid;port=$launch.port;copy=$launch.copy} | ConvertTo-Json | Set-Content -LiteralPath $statePath
$publicURL=$null
for($attempt=0;$attempt -lt 60;$attempt++){
  Start-Sleep -Milliseconds 500
  if(Test-Path -LiteralPath "$runtime\tunnel.err.log"){
    $content=Get-Content -LiteralPath "$runtime\tunnel.err.log" -Raw
    if($content -match 'https://[a-z0-9-]+\.trycloudflare\.com'){$publicURL=$Matches[0];break}
  }
}
if(-not $publicURL){throw 'Tunnel URL is not ready. Processes remain running; inspect runtime logs.'}
Write-Output "Open on iPhone: $publicURL/#access=$($launch.access)"
Write-Output "Server PID: $($launch.server_pid); tunnel PID: $($launch.tunnel_pid)"
Write-Output 'This access URL is session-only and is not saved to disk. Relaunch changes it.'
