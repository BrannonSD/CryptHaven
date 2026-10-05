param([string]$Vault = 'O:\CryptHaven Remote Vaults\Vault 01 - Remote Browser Test - 2026-10-04', [int]$Port=8765, [string]$Runtime='O:\CryptHaven-remote-runtime', [switch]$NoTunnel, [switch]$SelfTest)
$ErrorActionPreference='Stop'
New-Item -ItemType Directory -Force -Path $Runtime | Out-Null
$randomBytes=New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Fill($randomBytes)
$capability=[Convert]::ToBase64String($randomBytes).TrimEnd('=').Replace('+','-').Replace('/','_')
$env:CRYPTHAVEN_REMOTE_CAPABILITY=$capability
try {
  $serverArgs=@('-u', ('"'+$PSScriptRoot+'\server.py"'), '--vault', ('"'+$Vault+'"'), '--port', $Port)
  if($SelfTest){$serverArgs+='--selftest'}
  $serverProcess=Start-Process -FilePath (Get-Command python.exe).Source -ArgumentList $serverArgs -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -RedirectStandardOutput "$Runtime\server-$Port.out.log" -RedirectStandardError "$Runtime\server-$Port.err.log" -PassThru
} finally {Remove-Item Env:\CRYPTHAVEN_REMOTE_CAPABILITY}
$result=@{server_pid=$serverProcess.Id;port=$Port;access=$capability;copy=$Vault}
if(-not $NoTunnel){
  $tunnelProcess=Start-Process -FilePath (Get-Command cloudflared.exe).Source -ArgumentList @('tunnel','--url',"http://127.0.0.1:$Port",'--no-autoupdate') -WindowStyle Hidden -RedirectStandardOutput "$Runtime\tunnel.out.log" -RedirectStandardError "$Runtime\tunnel.err.log" -PassThru
  $result.tunnel_pid=$tunnelProcess.Id
}
$result | ConvertTo-Json -Compress
