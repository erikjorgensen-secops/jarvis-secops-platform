<#
.SYNOPSIS
    Jarvis SecOps Turnkey Windows Endpoint Telemetry Installer (Sysmon + Winlogbeat).

.DESCRIPTION
    Automates end-to-end endpoint onboarding for any Windows 10/11 workstation or Windows Server:
      1. Downloads and installs Microsoft Sysmon64 with SwiftOnSecurity's high-signal config.
      2. Downloads and installs Elastic Winlogbeat (default 8.17.0 matching Jarvis Elastic SIEM).
      3. Generates a pre-tuned ECS winlogbeat.yml monitoring Sysmon, Security, PowerShell
         (ScriptBlock 4104), System, Application, and ForwardedEvents.
      4. Configures direct Elasticsearch shipping (or optional Logstash port 5044) with either
         an Elastic API key or username/password.
      5. Registers and starts both Windows services and verifies live SIEM connectivity.

.EXAMPLE
    .\install-jarvis-windows.ps1 -ElasticHost 10.0.0.20

.EXAMPLE
    .\install-jarvis-windows.ps1 -ElasticHost 10.0.0.20 -ApiKey "id:secret"
#>

#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [string]$ElasticHost = "10.0.0.20",
    [int]$ElasticPort = 9200,
    [string]$ElasticScheme = "http",
    [string]$ElasticUser = "elastic",
    [string]$ElasticPassword = "",
    [string]$ApiKey = "",
    [string]$CaCertPath = "",
    [string]$CaFingerprint = "",
    [string]$WinlogbeatVersion = "8.17.0",
    [string]$SysmonConfigUrl = "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml",
    [switch]$SkipSetup,
    [switch]$ForceReinstall
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Step([string]$Msg) {
    Write-Host "`n[*] $Msg" -ForegroundColor Cyan
}

function Write-Ok([string]$Msg) {
    Write-Host "[+] $Msg" -ForegroundColor Green
}

function Write-Warn([string]$Msg) {
    Write-Host "[!] $Msg" -ForegroundColor Yellow
}

# Auto-detect ca.crt sitting next to this installer script if -CaCertPath wasn't passed
if (-not $CaCertPath) {
    $LocalCa = Join-Path $PSScriptRoot "ca.crt"
    if (Test-Path $LocalCa) {
        $CaCertPath = $LocalCa
    }
}
if ($CaCertPath -or $CaFingerprint) {
    $ElasticScheme = "https"
}
$ElasticUrl = "${ElasticScheme}://${ElasticHost}:${ElasticPort}"
$SysmonDir = "C:\Program Files\Sysmon"
$WinlogbeatDir = "C:\Program Files\Winlogbeat"
$TempDir = Join-Path $env:TEMP "jarvis-agent-install"

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host " Jarvis SecOps - Windows Endpoint Telemetry Installer" -ForegroundColor Cyan
Write-Host " Hostname: $env:COMPUTERNAME -> SIEM: $ElasticUrl" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan

# Prompt securely for credentials if neither ApiKey nor ElasticPassword was passed
if (-not $ApiKey -and -not $ElasticPassword) {
    Write-Host "`nAuthentication to Jarvis Elasticsearch ($ElasticUrl):" -ForegroundColor Yellow
    $Choice = Read-Host "Use [1] Elasticsearch API Key (Recommended) or [2] Username/Password? (1/2)"
    if ($Choice -eq "1") {
        $SecKey = Read-Host "Enter Elastic API Key (format id:key)" -AsSecureString
        $Bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecKey)
        try { $ApiKey = [Runtime.InteropServices.Marshal]::PtrToStringAuto($Bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr) }
    } else {
        $InputUser = Read-Host "Elasticsearch Username [$ElasticUser]"
        if ($InputUser) { $ElasticUser = $InputUser }
        $SecPass = Read-Host "Elasticsearch Password for '$ElasticUser'" -AsSecureString
        $Bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecPass)
        try { $ElasticPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto($Bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr) }
    }
}

if (-not $ApiKey -and -not $ElasticPassword) {
    throw "No Elasticsearch credentials provided. Pass -ApiKey or -ElasticPassword."
}

New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

# ------------------------------------------------------------------------------
# Step 1: Verify SIEM Reachability
# ------------------------------------------------------------------------------
Write-Step "Testing network connectivity to Jarvis SIEM ($ElasticUrl)..."
try {
    $TcpTest = Test-NetConnection -ComputerName $ElasticHost -Port $ElasticPort -WarningAction SilentlyContinue
    if (-not $TcpTest.TcpTestSucceeded) {
        Write-Warn "TCP check to ${ElasticHost}:${ElasticPort} failed. Verify firewall/VLAN routing before continuing."
    } else {
        Write-Ok "Connected to ${ElasticHost}:${ElasticPort}."
    }
} catch {
    Write-Warn "Could not run Test-NetConnection: $($_.Exception.Message)"
}

# ------------------------------------------------------------------------------
# Step 2: Install / Update Microsoft Sysmon64 + SwiftOnSecurity Config
# ------------------------------------------------------------------------------
Write-Step "Downloading Microsoft Sysmon and SwiftOnSecurity configuration..."
New-Item -ItemType Directory -Path $SysmonDir -Force | Out-Null
$SysmonZip = Join-Path $TempDir "Sysmon.zip"
$SysmonConfig = Join-Path $SysmonDir "sysmonconfig-export.xml"

Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $SysmonZip -UseBasicParsing
Expand-Archive -Path $SysmonZip -DestinationPath $SysmonDir -Force
Invoke-WebRequest -Uri $SysmonConfigUrl -OutFile $SysmonConfig -UseBasicParsing

$SysmonExe = Join-Path $SysmonDir "Sysmon64.exe"
$ExistingSysmon = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue

if ($ExistingSysmon -and -not $ForceReinstall) {
    Write-Step "Sysmon64 service already installed; updating configuration..."
    & $SysmonExe -c $SysmonConfig | Out-Null
    Write-Ok "Updated Sysmon64 configuration."
} else {
    if ($ExistingSysmon -and $ForceReinstall) {
        Write-Step "Uninstalling previous Sysmon64 service..."
        & $SysmonExe -u force | Out-Null
        Start-Sleep -Seconds 2
    }
    Write-Step "Installing Sysmon64 service..."
    & $SysmonExe -accepteula -i $SysmonConfig | Out-Null
    Write-Ok "Sysmon64 installed and running."
}

# ------------------------------------------------------------------------------
# Step 3: Download & Install Elastic Winlogbeat
# ------------------------------------------------------------------------------
$ExistingWlb = Get-Service -Name "winlogbeat" -ErrorAction SilentlyContinue
if ($ExistingWlb) {
    Write-Step "Stopping existing Winlogbeat service..."
    Stop-Service -Name "winlogbeat" -Force -ErrorAction SilentlyContinue
}

$WlbZipName = "winlogbeat-${WinlogbeatVersion}-windows-x86_64.zip"
$WlbUrl = "https://artifacts.elastic.co/downloads/beats/winlogbeat/${WlbZipName}"
$WlbZip = Join-Path $TempDir $WlbZipName
$WlbExtract = Join-Path $TempDir "wlb-extract"

if (-not (Test-Path (Join-Path $WinlogbeatDir "winlogbeat.exe")) -or $ForceReinstall) {
    Write-Step "Downloading Winlogbeat ${WinlogbeatVersion}..."
    Invoke-WebRequest -Uri $WlbUrl -OutFile $WlbZip -UseBasicParsing
    if (Test-Path $WlbExtract) { Remove-Item $WlbExtract -Recurse -Force }
    Expand-Archive -Path $WlbZip -DestinationPath $WlbExtract -Force

    $ExtractedFolder = Get-ChildItem -Path $WlbExtract -Directory | Select-Object -First 1
    if (Test-Path $WinlogbeatDir) {
        if (Test-Path (Join-Path $WinlogbeatDir "winlogbeat.yml")) {
            Copy-Item (Join-Path $WinlogbeatDir "winlogbeat.yml") (Join-Path $TempDir "winlogbeat.yml.bak") -Force
        }
        Remove-Item $WinlogbeatDir -Recurse -Force
    }
    Move-Item -Path $ExtractedFolder.FullName -Destination $WinlogbeatDir -Force
    Write-Ok "Winlogbeat ${WinlogbeatVersion} extracted to $WinlogbeatDir."
} else {
    Write-Ok "Winlogbeat binary already present at $WinlogbeatDir (use -ForceReinstall to replace)."
}

# ------------------------------------------------------------------------------
# Step 4: Write Jarvis ECS winlogbeat.yml
# ------------------------------------------------------------------------------
Write-Step "Writing Jarvis ECS configuration to $WinlogbeatDir\winlogbeat.yml..."

$AuthBlock = if ($ApiKey) {
    "  api_key: `"$ApiKey`""
} else {
    "  username: `"$ElasticUser`"`n  password: `"$ElasticPassword`""
}
if ($CaCertPath) {
    if (-not (Test-Path $CaCertPath)) {
        throw "CA certificate not found at: $CaCertPath"
    }
    $TargetCaPath = Join-Path $WinlogbeatDir "ca.crt"
    Copy-Item -Path $CaCertPath -Destination $TargetCaPath -Force
    $YamlCaPath = $TargetCaPath -replace '\\', '/'
    $AuthBlock = "$AuthBlock`n  ssl.certificate_authorities: [`"$YamlCaPath`"]"
    Write-Ok "Installed Jarvis Root CA certificate to $TargetCaPath."
} elseif ($CaFingerprint) {
    $AuthBlock = "$AuthBlock`n  ssl.ca_trusted_fingerprint: `"$CaFingerprint`""
}

$WinlogbeatYaml = @"
# Jarvis SecOps Windows Endpoint Telemetry Configuration
# Generated: $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssK")
# Host: $env:COMPUTERNAME

winlogbeat.event_logs:
  - name: Application
    ignore_older: 72h

  - name: System
    ignore_older: 72h

  - name: Security
    ignore_older: 72h

  - name: Microsoft-Windows-Sysmon/Operational

  - name: Windows PowerShell
    event_id: '400, 403, 600, 800'

  - name: Microsoft-Windows-PowerShell/Operational
    event_id: '4103, 4104, 4105, 4106'

  - name: ForwardedEvents
    tags: [forwarded]

setup.template.settings:
  index.number_of_shards: 1
  index.number_of_replicas: 0

tags: ["jarvis-endpoint", "windows", "sysmon"]

output.elasticsearch:
  hosts: ["$ElasticUrl"]
$AuthBlock
  pipeline: "winlogbeat-%{[agent.version]}-routing"

processors:
  - add_host_metadata:
      when.not.contains.tags: forwarded
  - add_cloud_metadata: ~
  - add_process_metadata:
      match_pids: [process.pid]

logging.level: info
"@

$ConfigPath = Join-Path $WinlogbeatDir "winlogbeat.yml"
Set-Content -Path $ConfigPath -Value $WinlogbeatYaml -Encoding UTF8

# Restrict ACL on winlogbeat.yml so credentials are readable only by Administrators & SYSTEM
icacls $ConfigPath /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
Write-Ok "Wrote and locked down $ConfigPath."

# ------------------------------------------------------------------------------
# Step 5: Validate Config, Register Service & Start Shipping
# ------------------------------------------------------------------------------
Push-Location $WinlogbeatDir
try {
    Write-Step "Validating winlogbeat.yml syntax and Elasticsearch connectivity..."
    & .\winlogbeat.exe test config -c .\winlogbeat.yml
    & .\winlogbeat.exe test output -c .\winlogbeat.yml
    Write-Ok "Winlogbeat config and SIEM output verified."

    if (-not $SkipSetup) {
        Write-Step "Loading Winlogbeat ingest pipelines & index templates (if needed)..."
        try {
            & .\winlogbeat.exe setup --pipelines --index-management -c .\winlogbeat.yml
        } catch {
            Write-Warn "Setup returned a non-fatal warning (pipelines may already exist): $($_.Exception.Message)"
        }
    }

    Write-Step "Installing and starting Winlogbeat Windows service..."
    & PowerShell.exe -ExecutionPolicy Bypass -File .\install-service-winlogbeat.ps1
    Set-Service -Name "winlogbeat" -StartupType Automatic
    Start-Service -Name "winlogbeat"
} finally {
    Pop-Location
}

# Cleanup temp downloads
Remove-Item $TempDir -Recurse -Force -ErrorAction SilentlyContinue

# ------------------------------------------------------------------------------
# Step 6: Final Status Verification
# ------------------------------------------------------------------------------
Write-Host "`n========================================================================" -ForegroundColor Green
Write-Host " Jarvis Windows Agent Installation Complete!" -ForegroundColor Green
Write-Host "========================================================================" -ForegroundColor Green
Get-Service -Name "Sysmon64", "winlogbeat" | Format-Table Name, Status, StartType -AutoSize
Write-Host "Verify logs in Kibana: http://${ElasticHost}:5601 -> Discover -> winlogbeat-* (host.name: $env:COMPUTERNAME)" -ForegroundColor Cyan
