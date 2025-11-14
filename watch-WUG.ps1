<#
.SYNOPSIS
  External watchdog for WhatsUp Gold (WUG) that checks the WUG web UI and alerts on DOWN/RECOVERY.

.DESCRIPTION
  This script is designed to run on a host OTHER than your WUG server. It periodically performs an HTTP(S)
  check to the WUG web UI. It uses a small JSON state file to avoid alert storms (requires N failures
  before a DOWN alert; sends one RECOVERY when it comes back). Alerts can be sent via Email and/or
  Microsoft Teams (Incoming Webhook). The script writes a rotating log for audit/debug.

.PARAMETER WugUrl
  The base URL to the WUG web user interface. Example: https://wugserver.yourdomain.local

.PARAMETER TimeoutSec
  HTTP timeout in seconds for the check.

.PARAMETER ConsecutiveFailuresToAlert
  Number of consecutive failures required before sending the first DOWN alert.

.PARAMETER StatePath
  Path to the persistent state JSON file. Default is %ProgramData%\WUGWatch\watch-wug-state.json.

.PARAMETER LogPath
  Path to the log file. Default is %ProgramData%\WUGWatch\watch-wug.log.

.PARAMETER IgnoreSslErrors
  If set, disables certificate validation (useful for self-signed certs). Prefer FALSE if you have a valid cert.

.PARAMETER UseEmail
  Enable email notifications.

.PARAMETER SmtpServer, SmtpPort, SmtpUser, SmtpPass, MailFrom, MailTo, MailSubjectPrefix
  Email configuration. SmtpPass can be supplied as plain text or via a SecretManagement vault (see NOTES).

.PARAMETER UseTeams
  Enable Microsoft Teams (Incoming Webhook) notifications.

.PARAMETER TeamsWebhookUrl
  The Teams Incoming Webhook URL.

.PARAMETER QuietSuccess
  If set, suppresses "healthy" informational log lines to keep logs small.

.EXAMPLE
  # Run locally (one check)
  .\Watch-WUG.ps1 -WugUrl https://wugserver.local -UseTeams `
    -TeamsWebhookUrl 'https://outlook.office.com/webhook/...' -UseEmail `
    -SmtpServer 'smtp.example.com' -SmtpPort 587 -SmtpUser monitor@example.com `
    -SmtpPass (Read-Host -AsSecureString) -MailFrom monitor@example.com -MailTo alerts@example.com -Verbose

.EXAMPLE
  # Schedule in Task Scheduler every 5 minutes:
  # Program/script: powershell.exe
  # Arguments: -ExecutionPolicy Bypass -File "C:\Scripts\Watch-WUG.ps1" -WugUrl https://wugserver.local -UseTeams -TeamsWebhookUrl "..." -UseEmail -SmtpServer smtp.example.com -SmtpPort 587 -SmtpUser monitor@example.com -SmtpPass "YOUR_PASSWORD" -MailFrom monitor@example.com -MailTo alerts@example.com

.NOTES
  - Exit codes: 0=UP (success), 1=soft failure (below alert threshold), 2=DOWN (alert sent), 3=non-check failure (config or runtime error).
  - Email: Send-MailMessage is deprecated in newer PS; this script uses System.Net.Mail (SmtpClient) for compatibility.
  - Secrets: Prefer passing SmtpPass as a SecureString (Read-Host -AsSecureString) or retrieving from a secret vault.
  - Logging: Rotates when >5 MB (keeps up to 3 archives). Increase/decrease per your needs.
  - SSL: Set -IgnoreSslErrors:$false when using a proper certificate.

#>

[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [string]$WugUrl,

  [int]$TimeoutSec = 10,

  [int]$ConsecutiveFailuresToAlert = 2,

  [string]$StatePath = "$env:ProgramData\WUGWatch\watch-wug-state.json",

  [string]$LogPath = "$env:ProgramData\WUGWatch\watch-wug.log",

  [switch]$IgnoreSslErrors = $true,

  # Email
  [switch]$UseEmail,
  [string]$SmtpServer = "",
  [int]$SmtpPort = 587,
  [string]$SmtpUser = "",
  [Parameter()]
  [System.Security.SecureString]$SmtpPass,
  [string]$MailFrom = "",
  [string]$MailTo = "",
  [string]$MailSubjectPrefix = "[WUG]",

  # Teams
  [switch]$UseTeams,
  [string]$TeamsWebhookUrl = "",

  # Reduce noise
  [switch]$QuietSuccess
)

#region ===== Utilities: Paths, Logging, JSON State ===============================================

# Ensure data directory exists (ProgramData\WUGWatch)
try {
  $dataDir = Split-Path -Path $StatePath -Parent
  if (-not (Test-Path $dataDir)) { New-Item -ItemType Directory -Path $dataDir -Force | Out-Null }
  $logDir = Split-Path -Path $LogPath -Parent
  if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
} catch {
  Write-Error "Failed to prepare directories for state/logs: $($_.Exception.Message)"
  exit 3
}

# Simple log with size-based rotation (5 MB, keep 3 archives)
function Write-Log {
  param(
    [string]$Message,
    [ValidateSet('INFO','WARN','ERROR','DEBUG')]
    [string]$Level = 'INFO',
    [switch]$Force  # write even if QuietSuccess is set
  )

  if ($QuietSuccess -and $Level -eq 'INFO' -and -not $Force) { return }

  $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')
  $line = "$timestamp [$Level] $Message"

  try {
    # Rotate if needed
    if (Test-Path $LogPath) {
      $size = (Get-Item $LogPath).Length
      if ($size -gt 5MB) {
        for ($i = 3; $i -ge 1; $i--) {
          $src = "$LogPath.$i"
          $dst = "$LogPath." + ($i + 1)
          if (Test-Path $dst) { Remove-Item $dst -Force -ErrorAction SilentlyContinue }
          if (Test-Path $src) { Rename-Item $src $dst -Force }
        }
        Copy-Item $LogPath "$LogPath.1" -Force
        Clear-Content $LogPath
      }
    }
    Add-Content -Path $LogPath -Value $line
  } catch {
    Write-Verbose "Logging failed: $($_.Exception.Message)"
  }
}

# JSON state helpers
function Get-State {
  Write-Log "State path: $StatePath" 'DEBUG'
  if (-not (Test-Path $StatePath)) {
    return [ordered]@{ schema=1; status='UNKNOWN'; failCount=0; lastChange=(Get-Date).ToString('s') }
  }
  try {
    $raw = Get-Content -Path $StatePath -Raw -ErrorAction Stop
    $obj = $raw | ConvertFrom-Json -ErrorAction Stop
    if (-not $obj.schema) { $obj | Add-Member -NotePropertyName schema -NotePropertyValue 1 -Force }
    # Coerce types (JSON may return numeric as string)
    $obj.failCount  = [int]$obj.failCount
    $obj.status     = [string]$obj.status
    $obj.lastChange = [string]$obj.lastChange
    return $obj
  } catch {
    Write-Log "State file unreadable; reinitializing. Error: $($_.Exception.Message)" 'WARN'
    return [ordered]@{ schema=1; status='UNKNOWN'; failCount=0; lastChange=(Get-Date).ToString('s') }
  }
}

function Save-State($state) {
  try {
    $json = $state | ConvertTo-Json -Depth 5
    $tmp  = "$StatePath.tmp"
    $json | Set-Content -Path $tmp -Encoding UTF8
    Move-Item -Path $tmp -Destination $StatePath -Force
    Write-Log "State saved: failCount=$([int]$state.failCount); status=$($state.status)" 'DEBUG'
  } catch {
    Write-Log "Failed saving state at ${StatePath}: $($_.Exception.Message)" 'ERROR'
  }
}

#endregion ==========================================================================================

#region ===== Safety: Basic Config Validation =======================================================

function Validate-Config {
  $errors = @()

  if ($UseEmail) {
    if (-not $SmtpServer) { $errors += "UseEmail specified but SmtpServer is empty." }
    if (-not $MailFrom)   { $errors += "UseEmail specified but MailFrom is empty." }
    if (-not $MailTo)     { $errors += "UseEmail specified but MailTo is empty." }
    if (-not $SmtpPass)   { $errors += "UseEmail specified but SmtpPass is not provided (use Read-Host -AsSecureString or a secret vault)." }
  }

  if ($UseTeams) {
    if (-not $TeamsWebhookUrl) { $errors += "UseTeams specified but TeamsWebhookUrl is empty." }
  }

  if ($errors.Count -gt 0) {
    $errors | ForEach-Object { Write-Log $_ 'ERROR' }
    throw "Configuration errors detected. See log at $LogPath."
  }
}

#endregion ==========================================================================================

#region ===== Network: HTTP Check, SSL Handling =====================================================

# Optionally disable SSL validation (self-signed certs)
if ($IgnoreSslErrors) {
  try {
    Add-Type -TypeDefinition @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
  public bool CheckValidationResult(ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) { return true; }
}
"@ -ErrorAction Stop
    [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy
    Write-Verbose "SSL certificate validation disabled (IgnoreSslErrors)."
  } catch {
    Write-Log "Failed to disable SSL validation: $($_.Exception.Message)" 'WARN'
  }
}

function Test-Wug {
  <#
    .SYNOPSIS
      Returns $true if WUG responds with a 2xx/3xx HTTP code within TimeoutSec; otherwise $false.
  #>
  try {
    $response = Invoke-WebRequest -Uri $WugUrl -TimeoutSec $TimeoutSec -UseBasicParsing -MaximumRedirection 5
    if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 400) {
      Write-Verbose "HTTP check OK: $($response.StatusCode)"
      return $true
    } else {
      Write-Verbose "HTTP check BAD: $($response.StatusCode)"
      return $false
    }
  } catch {
    Write-Verbose "HTTP request failed: $($_.Exception.Message)"
    return $false
  }
}

#endregion ==========================================================================================

#region ===== Notifications: Email & Teams ==========================================================

function ConvertTo-PlainText([System.Security.SecureString]$sec) {
  if (-not $sec) { return "" }
  $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
  try { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
  finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}

function Send-EmailAlert {
  param(
    [Parameter(Mandatory=$true)][string]$Subject,
    [Parameter(Mandatory=$true)][string]$Body
  )
  if (-not $UseEmail) { return }

  try {
    $pwdPlain = ConvertTo-PlainText $SmtpPass
    $smtp = New-Object System.Net.Mail.SmtpClient($SmtpServer, $SmtpPort)
    $smtp.EnableSsl = $true
    if ($SmtpUser) {
      $smtp.Credentials = New-Object System.Net.NetworkCredential($SmtpUser, $pwdPlain)
    }
    $mail = New-Object System.Net.Mail.MailMessage($MailFrom, $MailTo, $Subject, $Body)
    $smtp.Send($mail)
    Write-Log "Email sent: $Subject" 'INFO'
  } catch {
    Write-Log "Email send failed: $($_.Exception.Message)" 'WARN'
  }
}

function Send-TeamsAlert {
  param(
    [Parameter(Mandatory=$true)][string]$Title,
    [Parameter(Mandatory=$true)][string]$Text
  )
  if (-not $UseTeams) { return }

  try {
    $color = if ($Title -match '(DOWN|unreachable)') { 'C00000' } else { '2EB886' }
    $payload = @{
      "@type"      = "MessageCard"
      "@context"   = "https://schema.org/extensions"
      "themeColor" = $color
      "summary"    = $Title
      "title"      = $Title
      "text"       = $Text
    } | ConvertTo-Json -Depth 5

    Invoke-RestMethod -Uri $TeamsWebhookUrl -Method Post -ContentType 'application/json' -Body $payload -TimeoutSec 10
    Write-Log "Teams alert sent: $Title" 'INFO'
  } catch {
    Write-Log "Teams post failed: $($_.Exception.Message)" 'WARN'
  }
}

#endregion ==========================================================================================

#region ===== Main: State Machine + Exit Codes ======================================================

$start = Get-Date
Write-Log "===== Run start. Checking $WugUrl (timeout ${TimeoutSec}s) =====" 'INFO' -Force

try { Validate-Config } catch { Write-Error $_; exit 3 }

$state = Get-State
Write-Verbose ("Current state: {0}" -f ($state | ConvertTo-Json -Compress))

$ok = Test-Wug

if ($ok) {
  # Healthy path: reset fail count, handle RECOVERY transition.
  if ($state.status -ne 'UP') {
    $state.status = 'UP'
    $state.failCount = 0
    $state.lastChange = (Get-Date).ToString('s')
    Save-State $state

    $subject = "$MailSubjectPrefix RECOVERY: WhatsUp Gold is reachable"
    $body = @"
Host time:     $(Get-Date)
URL:           $WugUrl

Status:        RECOVERY (responding within ${TimeoutSec}s)
Previous state: $($state.status)
"@
    Send-EmailAlert -Subject $subject -Body $body
    Send-TeamsAlert  -Title  "RECOVERY: WhatsUp Gold is reachable" -Text $body

    Write-Log "RECOVERY: WUG reachable." 'INFO' -Force
    exit 0
  } else {
    # Still UP — quiet log unless forced
    $state.failCount = 0
    Save-State $state
    Write-Log "Healthy: WUG reachable." 'INFO'
    exit 0
  }
}
else {
  # Failure path: increment and decide whether to alert
  $state.failCount = [int]$state.failCount + 1
  $shouldAlert = ($state.status -ne 'DOWN' -and $state.failCount -ge $ConsecutiveFailuresToAlert)

  if ($shouldAlert) {
    $state.status = 'DOWN'
    $state.lastChange = (Get-Date).ToString('s')
    Save-State $state

    $subject = "$MailSubjectPrefix ALERT: WhatsUp Gold DOWN or unreachable"
    $body = @"
Host time:     $(Get-Date)
URL:           $WugUrl
Timeout:       ${TimeoutSec}s
Consecutive failures: $($state.failCount)

Status:        DOWN (threshold reached: $ConsecutiveFailuresToAlert)
"@
    Send-EmailAlert -Subject $subject -Body $body
    Send-TeamsAlert  -Title  "ALERT: WhatsUp Gold DOWN or unreachable" -Text $body

    Write-Log "ALERT: WUG DOWN or unreachable. FailCount=$($state.failCount)" 'WARN' -Force
    exit 2
  } else {
    Save-State $state
    Write-Log "Soft fail (no alert yet). FailCount=$($state.failCount)/$ConsecutiveFailuresToAlert" 'WARN'
    exit 1
  }
}

#endregion ==========================================================================================