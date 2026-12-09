# Fully automated iis2bleed RCE-chain lab build (isolated NemesIIS-Lab guest only).
# Idempotent: safe to re-run from the S0-vuln snapshot.
#
# Builds:
#   /iis2bleed as a real IIS Application (so <machineKey> actually takes effect)
#   app.aspx    a WebForms page that emits __VIEWSTATE signed with that machineKey
#   web.config  synthetic connection string + synthetic machineKey, padded to ~57 KB
#               so it lands in the heap block right after the cached 128 KB vehicle
#   vehicle.bin 128 KB static file used as the over-read vehicle
#
# Every secret here is synthetic and lab-only.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module WebAdministration

$site = 'Default Web Site'
$root = 'C:\inetpub\wwwroot\iis2bleed'
$configPath = Join-Path $root 'web.config'
$vehiclePath = Join-Path $root 'vehicle.bin'
$aspxPath = Join-Path $root 'app.aspx'
$pool = 'iis2bleedPool'
$targetSize = 57219

$validationKey = 'B4F1AD0C14DB1BB5DE93D08AFCB56429F996E0E6D33263207D7E7846635ACE3A4A9030D80EE7B84300B14D53FEF662911F60F8384AE0C87CD81C039F43DEF2FB'
$decryptionKey = 'CB0FFB6331D9C1996EF4199A2BEBF9D039CDE3B2029BAF0D846E5662758275ED'
$sqlPassword = 'D?2NcSJ%-sGagh^ktw_*'
$canary = 'IIS2BLEED_CANARY_20261209_A7D4F1C9'

New-Item -ItemType Directory -Path $root -Force | Out-Null

# ---------------------------------------------------------------- vehicle
if (-not (Test-Path $vehiclePath) -or (Get-Item $vehiclePath).Length -ne (128 * 1024)) {
    $vehicle = New-Object byte[] (128 * 1024)
    for ($i = 0; $i -lt $vehicle.Length; $i++) { $vehicle[$i] = ($i * 131 + 17) -band 0xff }
    [IO.File]::WriteAllBytes($vehiclePath, $vehicle)
}

# ---------------------------------------------------------------- aspx page
$aspx = @'
<%@ Page Language="C#" EnableViewState="true" %>
<!doctype html>
<html>
<head><title>iis2bleed lab app</title></head>
<body>
<form id="form1" runat="server">
  <asp:Label ID="Status" runat="server" Text="iis2bleed isolated lab application" />
  <asp:TextBox ID="Note" runat="server" Text="lab" />
  <asp:Button ID="Go" runat="server" Text="Submit" />
</form>
</body>
</html>
'@
[IO.File]::WriteAllText($aspxPath, $aspx, [Text.Encoding]::ASCII)

# ---------------------------------------------------------------- web.config
# machineKey and connectionStrings stay at the very top: the over-read reaches
# only the first few hundred bytes of the block that follows the vehicle.
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append(@"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="SiteSqlServer" connectionString="Server=sql-lab01.corp.local;Database=ShopProd;User ID=shop_app;Password=$sqlPassword;Encrypt=True;TrustServerCertificate=True" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <system.web>
    <compilation debug="false" />
    <machineKey validationKey="$validationKey" decryptionKey="$decryptionKey" validation="HMACSHA256" decryption="AES" />
    <pages enableViewStateMac="true" viewStateEncryptionMode="Never" />
    <customErrors mode="Off" />
  </system.web>
  <appSettings>
    <add key="IIS2BLEED_TEST" value="$canary" />

"@.Replace("`r`n", "`n").Replace("`n", "`r`n"))

$i = 0
while ($sb.Length -lt ($targetSize - 60)) {
    $i++
    [void]$sb.Append(("    <add key=`"LabSetting{0:D5}`" value=`"synthetic-{0:D5}`" />`r`n" -f $i))
}
[void]$sb.Append("  </appSettings>`r`n</configuration>`r`n")
[IO.File]::WriteAllText($configPath, $sb.ToString(), [Text.Encoding]::ASCII)

# ---------------------------------------------------------------- 8.3 name
$short = (& cmd.exe /d /c "dir /x `"$root`"") -join "`n"
if ($short -notmatch 'WEB~1\.CON') {
    & fsutil.exe file setshortname $configPath WEB~1.CON | Out-Null
    $short = (& cmd.exe /d /c "dir /x `"$root`"") -join "`n"
}

# ---------------------------------------------------------------- IIS application
if (-not (Test-Path "IIS:\AppPools\$pool")) {
    New-WebAppPool -Name $pool | Out-Null
}
Set-ItemProperty "IIS:\AppPools\$pool" -Name managedRuntimeVersion -Value 'v4.0'
Set-ItemProperty "IIS:\AppPools\$pool" -Name managedPipelineMode -Value 'Integrated'

$app = Get-WebApplication -Site $site -Name 'iis2bleed' -ErrorAction SilentlyContinue
if (-not $app) {
    New-WebApplication -Site $site -Name 'iis2bleed' -PhysicalPath $root -ApplicationPool $pool | Out-Null
} else {
    Set-ItemProperty "IIS:\Sites\$site\iis2bleed" -Name applicationPool -Value $pool
}

# ---------------------------------------------------------------- https (HTTP/2 needs TLS)
$binding = Get-WebBinding -Name $site -Protocol https -Port 443 -ErrorAction SilentlyContinue
if (-not $binding) {
    New-WebBinding -Name $site -Protocol https -IPAddress '*' -Port 443 | Out-Null
}
$cert = Get-ChildItem Cert:\LocalMachine\My |
    Where-Object { $_.FriendlyName -eq 'IIS2Bleed isolated lab' -and $_.NotAfter -gt (Get-Date).AddDays(1) } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -DnsName 'iis2bleed.lab' `
        -CertStoreLocation 'Cert:\LocalMachine\My' `
        -FriendlyName 'IIS2Bleed isolated lab' `
        -NotAfter (Get-Date).AddDays(30)
}
(Get-WebBinding -Name $site -Protocol https -Port 443).AddSslCertificate($cert.Thumbprint, 'My')

$fwName = 'IIS2Bleed Lab HTTPS from host'
if (-not (Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $fwName -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort 443 -RemoteAddress 192.168.56.1 -Profile Any | Out-Null
}

Start-WebSite -Name $site -ErrorAction SilentlyContinue
& iisreset /restart | Out-Null

# ---------------------------------------------------------------- warm + report
$identity = (Get-ItemProperty "IIS:\AppPools\$pool" -Name processModel).identityType
$aspxStatus = 'not-tried'
$viewStateSeen = $false
try {
    Add-Type -AssemblyName System.Net.Http
    [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    $resp = Invoke-WebRequest -Uri 'https://localhost/iis2bleed/app.aspx' -UseBasicParsing -TimeoutSec 30
    $aspxStatus = $resp.StatusCode
    $viewStateSeen = $resp.Content -match '__VIEWSTATE'
} catch {
    $aspxStatus = "error: $($_.Exception.Message)"
}

[pscustomobject]@{
    ConfigSize = (Get-Item $configPath).Length
    ConfigSha256 = (Get-FileHash $configPath -Algorithm SHA256).Hash
    VehicleLength = (Get-Item $vehiclePath).Length
    ShortNameReady = [bool]($short -match 'WEB~1\.CON')
    IsApplication = [bool](Get-WebApplication -Site $site -Name 'iis2bleed' -ErrorAction SilentlyContinue)
    AppPool = $pool
    AppPoolIdentity = $identity
    AspxStatus = $aspxStatus
    ViewStateEmitted = $viewStateSeen
    HttpsListener = [bool](Get-NetTCPConnection -State Listen -LocalPort 443 -ErrorAction SilentlyContinue)
} | ConvertTo-Json -Compress
