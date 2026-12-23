# patchwatch-agent für Windows (x64; ab Windows 10 / Server 2016): installieren, aktualisieren, entfernen.
# In einer PowerShell "Als Administrator":
#
#   powershell -ExecutionPolicy Bypass -File install.ps1 -ServerUrl https://patchwatch.example.org
#   powershell -ExecutionPolicy Bypass -File install.ps1              (aktualisieren; Einstellungen und Token bleiben)
#   powershell -ExecutionPolicy Bypass -File install.ps1 -NewToken    (nach "Token erneuern")
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Mode write  (oder: -Mode read-only)
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
#
# Zwei Arten, mit -Mode wählbar (ohne Angabe bleibt die bisherige, bei einer Neuinstallation read-only):
#   read-only  Der Agent meldet nur: Windows-Version, installierte Software, offene Updates, ausstehender Neustart. Er
#              ändert nichts und läuft ohne Administratorrechte (Konto "Lokaler Dienst") über zwei geplante Aufgaben.
#   write      Zusätzlich läuft patchwatch-agent-write.exe als System. Es installiert Updates und Software, aber nur, was
#              write.toml im Programmordner erlaubt.
# Beide öffnen keinen Port.
# Der Token wird ohne Anzeige abgefragt oder mit -TokenFile aus einer Datei gelesen, nie als Argument angenommen.
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$ServerUrl,
    # Datei mit dem Token statt der Abfrage.
    [string]$TokenFile,
    # Den gespeicherten Token ersetzen.
    [switch]$NewToken,
    [ValidateSet('read-only', 'write')]
    [string]$Mode,
    # Selbst gebaute Programme statt der veröffentlichten.
    [string]$ExePath,
    [string]$WriteExePath,
    # http:// erlauben (nur für Tests).
    [switch]$InsecureHttp,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Alle drei trägt der Release-Lauf ein: Wer diesem Skript vertraut, bekommt genau die dazugehörigen Programme.
$Version = ''
$ExeSha256 = ''
$WriteSha256 = ''

$Dir = Join-Path $env:ProgramW6432 'patchwatch'
$Exe = Join-Path $Dir 'patchwatch-agent.exe'
$Config = Join-Path $Dir 'agent.toml'
$Token = Join-Path $Dir 'token'
$State = Join-Path $Dir 'state'
$ReportTask = 'patchwatch-agent'
$CheckinTask = 'patchwatch-agent-checkin'
$WriteExe = Join-Path $Dir 'patchwatch-agent-write.exe'
$Policy = Join-Path $Dir 'write.toml'
# Eigener Ordner: In "state" darf das Konto des Lese-Agents schreiben, dort hätte ein Programm mit Systemrechten nichts verloren.
$WriteState = Join-Path $Dir 'write-state'
$WriteTask = 'patchwatch-agent-write'
$DefaultPolicy = @'
# Was patchwatch auf diesem Host tun darf. Diese Datei entscheidet, nicht der Server.
# Mögliche Aktionen:
#   refresh           nach Updates suchen
#   upgrade_security  nur Sicherheitsupdates von Windows installieren
#   upgrade_all       alle Windows-Updates installieren
#   install           Software aus der Quelle von winget installieren oder aktualisieren
#   remove            Software entfernen (von Haus aus nicht erlaubt)
allow = ["refresh", "upgrade_security", "upgrade_all", "install"]

# Nur diese Software darf installiert oder entfernt werden. Ohne die Zeile ist es alles aus der Quelle von winget.
# packages = ["7zip.7zip", "Mozilla.Firefox"]
'@

# Konten über ihre SID, weil die Namen von der Sprache des Systems abhängen.
$LocalService = 'S-1-5-19'
$Admins = '*S-1-5-32-544'
$System = '*S-1-5-18'

function Set-Access([string]$Path, [string[]]$Grants) {
    & "$env:SystemRoot\System32\icacls.exe" $Path /inheritance:r /grant:r $Grants | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Rechte von $Path nicht gesetzt" }
}

function Stop-Agent {
    foreach ($name in $ReportTask, $CheckinTask) {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
            Disable-ScheduledTask -TaskName $name | Out-Null
            Stop-ScheduledTask -TaskName $name
        }
    }
    # Windows gibt eine Programmdatei erst frei, wenn ihr letzter Prozess beendet ist.
    Get-Process -Name 'patchwatch-agent' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $Exe } |
        ForEach-Object { Stop-Process -InputObject $_ -Force; $_.WaitForExit(10000) | Out-Null }
}

# Hält den Write-Agent an, aber nie mitten in einem Auftrag.
function Stop-Writer {
    if (-not (Get-ScheduledTask -TaskName $WriteTask -ErrorAction SilentlyContinue)) { return }
    Disable-ScheduledTask -TaskName $WriteTask | Out-Null
    # Er fragt minütlich kurz nach. Dauert es länger, arbeitet er.
    $deadline = (Get-Date).AddSeconds(30)
    while (Get-Process -Name 'patchwatch-agent-write' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $WriteExe }) {
        if ((Get-Date) -gt $deadline) {
            Enable-ScheduledTask -TaskName $WriteTask | Out-Null
            throw 'Auf diesem Host läuft gerade ein Auftrag. Bitte danach erneut versuchen. Es wurde nichts geändert.'
        }
        Start-Sleep -Seconds 1
    }
}

# Zurück auf read-only. write.toml bleibt für später liegen; ohne das Programm hat sie keine Wirkung.
function Remove-Writer {
    Stop-Writer
    if (Test-Path -LiteralPath $WriteExe) {
        & $WriteExe sign-off
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Abmelden beim Server fehlgeschlagen. Die Weboberfläche zeigt den Host weiter als Write an.' }
    }
    Unregister-ScheduledTask -TaskName $WriteTask -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($path in $WriteExe, $WriteState) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
}

function Get-Program([string]$Target, [string]$Own, [string]$Name, [string]$Sha256) {
    if ($Own) {
        Copy-Item -LiteralPath $Own -Destination $Target
        return
    }
    if (-not $Version -or $Sha256 -notmatch '^[0-9a-f]{64}$') {
        throw 'Dieses Skript stammt nicht aus einem Release. install.ps1 von der Release-Seite laden oder -ExePath (und -WriteExePath) angeben.'
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    # Die Fortschrittsanzeige bremst den Download in Windows PowerShell stark.
    $ProgressPreference = 'SilentlyContinue'
    $url = "https://github.com/EinNiki/patchwatch/releases/download/$Version/$Name-x86_64-windows.exe"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $Target
    if ((Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash -ne $Sha256) {
        throw 'Die Prüfsumme des Programms stimmt nicht. Es wurde nichts installiert.'
    }
}

function Read-Token {
    if ($TokenFile) {
        $text = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $TokenFile).ProviderPath)
    } else {
        $secret = Read-Host -Prompt 'Token aus der Weboberfläche (wird nicht angezeigt)' -AsSecureString
        $text = (New-Object Net.NetworkCredential('', $secret)).Password
    }
    $text = $text.Trim()
    if ($text -notmatch '^[A-Za-z0-9_-]{20,200}$') { throw 'Das ist kein gültiger Token.' }
    $text
}

function Register-Agent([string]$Name, [string]$Description, [string]$Arguments, $Triggers, [switch]$Write) {
    if ($Write) {
        $program = $WriteExe; $account = 'S-1-5-18'; $level = 'Highest'; $limit = New-TimeSpan -Hours 2
    } else {
        $program = $Exe; $account = $LocalService; $level = 'Limited'; $limit = New-TimeSpan -Minutes 10
    }
    $action = @{ Execute = $program; WorkingDirectory = $Dir }
    if ($Arguments) { $action.Argument = $Arguments }
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -ExecutionTimeLimit $limit
    Register-ScheduledTask -TaskName $Name -Description $Description -Force `
        -Action (New-ScheduledTaskAction @action) `
        -Trigger $Triggers `
        -Principal (New-ScheduledTaskPrincipal -UserId $account -LogonType ServiceAccount -RunLevel $level) `
        -Settings $settings | Out-Null
}

if ($Uninstall) {
    Remove-Writer
    Stop-Agent
    foreach ($name in $ReportTask, $CheckinTask) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $Dir) { Remove-Item -LiteralPath $Dir -Recurse -Force }
    Write-Host 'patchwatch-agent ist entfernt. Den Host in der Weboberfläche unter Agents löschen.'
    return
}

$writing = [bool](Get-ScheduledTask -TaskName $WriteTask -ErrorAction SilentlyContinue)
if ($Mode -eq 'read-only' -and $writing) {
    # Der Rückweg braucht keinen Download.
    Remove-Writer
    Write-Host 'Modus: Read-only. Der Write-Agent ist entfernt.'
    return
}
if (-not $Mode) { $Mode = if ($writing) { 'write' } else { 'read-only' } }

if (-not [Environment]::Is64BitOperatingSystem) { throw 'Der Agent braucht ein 64-Bit-Windows.' }
if ($ServerUrl) {
    $ServerUrl = $ServerUrl.TrimEnd('/')
    $schemes = if ($InsecureHttp) { 'https?' } else { 'https' }
    if ($ServerUrl -notmatch "^${schemes}://[A-Za-z0-9.:/_\[\]-]+$") { throw 'Die Adresse des Servers muss mit https:// beginnen (nur für Tests: http:// mit -InsecureHttp).' }
} elseif (-not (Test-Path -LiteralPath $Config)) {
    throw 'Bei der ersten Installation -ServerUrl angeben, zum Beispiel -ServerUrl https://patchwatch.example.org'
}
# Vor der ersten Änderung am System fragen.
$secretText = if ($TokenFile -or $NewToken -or -not (Test-Path -LiteralPath $Token)) { Read-Token }

New-Item -ItemType Directory -Force -Path $Dir, $State | Out-Null
# Alle dürfen lesen und ausführen, nur Administratoren ändern; allein in "state" schreibt der Agent.
Set-Access $Dir "${Admins}:(OI)(CI)F", "${System}:(OI)(CI)F", '*S-1-5-32-545:(OI)(CI)RX'
Set-Access $State "${Admins}:(OI)(CI)F", "${System}:(OI)(CI)F", "*${LocalService}:(OI)(CI)M"

$new = "$Exe.new"
$newWrite = "$WriteExe.new"
try {
    # Erst alles laden und prüfen, dann etwas ändern.
    Get-Program $new $ExePath 'patchwatch-agent' $ExeSha256
    if ($Mode -eq 'write') {
        Get-Program $newWrite $WriteExePath 'patchwatch-agent-write' $WriteSha256
        Stop-Writer
    }
    Stop-Agent
    Move-Item -LiteralPath $new -Destination $Exe -Force
    if ($Mode -eq 'write') { Move-Item -LiteralPath $newWrite -Destination $WriteExe -Force }
} finally {
    Remove-Item -LiteralPath $new, $newWrite -Force -ErrorAction SilentlyContinue
    # Bricht ein Update ab, läuft der bisherige Agent weiter.
    Get-ScheduledTask -TaskName $ReportTask, $CheckinTask, $WriteTask -ErrorAction SilentlyContinue | Enable-ScheduledTask | Out-Null
}

if ($ServerUrl) {
    $lines = @(
        '# Einstellungen des patchwatch-agent. Der Token steht in der Datei "token" daneben.'
        "server_url = `"$ServerUrl`""
        "token_file = '$Token'"
        'include_packages = true'
    )
    if ($InsecureHttp) { $lines += 'insecure_http = true' }
    # Ohne BOM: Out-File von Windows PowerShell schriebe eines, TOML kennt es nicht.
    [IO.File]::WriteAllText($Config, ($lines -join "`r`n") + "`r`n")
}
if ($secretText) {
    # Erst die Rechte, dann der Inhalt: Der Token ist nie für andere lesbar.
    if (-not (Test-Path -LiteralPath $Token)) { New-Item -ItemType File -Path $Token | Out-Null }
    Set-Access $Token "${Admins}:F", "${System}:F", "*${LocalService}:R"
    [IO.File]::WriteAllText($Token, $secretText)
}

$daily = New-ScheduledTaskTrigger -Daily -At '12:00' -RandomDelay (New-TimeSpan -Minutes 30)
$start = New-ScheduledTaskTrigger -AtStartup
$start.Delay = 'PT2M'
Register-Agent $ReportTask 'Meldet installierte Software und offene Updates an patchwatch.' '' @($daily, $start)
Register-Agent $CheckinTask 'Fragt patchwatch, ob ein neuer Bericht gewünscht ist.' 'checkin' `
    (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1))

if ($Mode -eq 'write') {
    New-Item -ItemType Directory -Force -Path $WriteState | Out-Null
    Set-Access $WriteState "${Admins}:(OI)(CI)F", "${System}:(OI)(CI)F"
    # Eigene Freigaben überstehen jedes Update.
    if (-not (Test-Path -LiteralPath $Policy)) { [IO.File]::WriteAllText($Policy, $DefaultPolicy) }
    Register-Agent $WriteTask 'Installiert Updates und Software, wenn patchwatch einen Auftrag hat und write.toml ihn erlaubt.' '' `
        (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)) -Write
    Write-Host "Modus: Write. Was erlaubt ist, steht in $Policy"
} else {
    Write-Host 'Modus: Read-only.'
}

Write-Host 'Installiert. Der erste Bericht wird gesendet, das kann einige Minuten dauern ...'
$result = Join-Path $State 'last-report.txt'
Remove-Item -LiteralPath $result -Force -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName $ReportTask
$deadline = (Get-Date).AddMinutes(6)
while (-not (Test-Path -LiteralPath $result) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
$outcome = if (Test-Path -LiteralPath $result) { [IO.File]::ReadAllText($result).Trim() } else { 'noch keine Rückmeldung' }
if ($outcome -eq 'ok') {
    Write-Host 'Bericht angekommen. Der Host erscheint jetzt in der Weboberfläche.'
} else {
    Write-Warning "Installiert, aber der erste Bericht ist nicht angekommen: $outcome"
    exit 1
}
