# patchwatch: zwischen "nur lesen" und "auch installieren" wechseln.
# In einer PowerShell "Als Administrator":
#
#   & "$env:ProgramFiles\patchwatch\switch.cmd" write    (Write-Agent dazu einrichten oder aktualisieren)
#   & "$env:ProgramFiles\patchwatch\switch.cmd" read     (Write-Agent wieder entfernen)
#
# Der Read-Agent läuft in beiden Fällen unverändert weiter; er selbst kann nie etwas installieren. Der Write-Agent ist ein
# eigenes Programm (patchwatch-agent-write.exe) und läuft als System. Er tut nur, was du in patchwatch anforderst und
# write.toml im Programmordner erlaubt. Er öffnet keinen Port.
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('write', 'read')]
    [string]$To,
    # Selbst gebautes Programm statt des veröffentlichten.
    [string]$ExePath
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Beides trägt der Release-Lauf ein: Wer diesem Skript vertraut, bekommt genau das dazugehörige Programm.
$Version = ''
$ExeSha256 = ''

$Dir = Join-Path $env:ProgramW6432 'patchwatch'
$Config = Join-Path $Dir 'agent.toml'
$WriteExe = Join-Path $Dir 'patchwatch-agent-write.exe'
$Policy = Join-Path $Dir 'write.toml'
# Eigener Ordner: In "state" darf das Konto des Read-Agents schreiben, dort hätte ein Programm mit Systemrechten nichts verloren.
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

function Set-Access([string]$Path, [string[]]$Grants) {
    & "$env:SystemRoot\System32\icacls.exe" $Path /inheritance:r /grant:r $Grants | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Rechte von $Path nicht gesetzt" }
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

if ($To -eq 'read') {
    Stop-Writer
    if (Test-Path -LiteralPath $WriteExe) {
        & $WriteExe sign-off
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Abmelden beim Server fehlgeschlagen. Die Weboberfläche zeigt den Host weiter als Write an.' }
    }
    Unregister-ScheduledTask -TaskName $WriteTask -Confirm:$false -ErrorAction SilentlyContinue
    # write.toml bleibt für später liegen; ohne das Programm hat sie keine Wirkung.
    foreach ($path in $WriteExe, $WriteState) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
    Write-Host 'Fertig: Dieser PC wird nur noch gelesen.'
    return
}

if (-not (Test-Path -LiteralPath $Config)) {
    throw 'Zuerst den Read-Agent einrichten (install.ps1), der Write-Agent nutzt dessen Verbindung.'
}
if (-not $ExePath -and (-not $Version -or $ExeSha256 -notmatch '^[0-9a-f]{64}$')) {
    throw 'Dieses Skript stammt nicht aus einem Release. switch.ps1 von der Release-Seite laden oder -ExePath angeben.'
}

$new = "$WriteExe.new"
try {
    # Erst laden und prüfen, dann etwas ändern.
    if ($ExePath) {
        Copy-Item -LiteralPath $ExePath -Destination $new
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        # Die Fortschrittsanzeige bremst den Download in Windows PowerShell stark.
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -UseBasicParsing -OutFile $new `
            -Uri "https://github.com/EinNiki/patchwatch/releases/download/$Version/patchwatch-agent-write-x86_64-windows.exe"
        if ((Get-FileHash -LiteralPath $new -Algorithm SHA256).Hash -ne $ExeSha256) {
            throw 'Die Prüfsumme des Programms stimmt nicht. Es wurde nichts installiert.'
        }
    }
    Stop-Writer
    Move-Item -LiteralPath $new -Destination $WriteExe -Force
} finally {
    Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
    # Bricht ein Update ab, läuft der bisherige Write-Agent weiter.
    Get-ScheduledTask -TaskName $WriteTask -ErrorAction SilentlyContinue | Enable-ScheduledTask | Out-Null
}

New-Item -ItemType Directory -Force -Path $WriteState | Out-Null
Set-Access $WriteState '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F'
# Eigene Freigaben überstehen jedes Update.
if (-not (Test-Path -LiteralPath $Policy)) { [IO.File]::WriteAllText($Policy, $DefaultPolicy) }
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName $WriteTask -Force `
    -Description 'Installiert Updates und Software, wenn patchwatch einen Auftrag hat und write.toml ihn erlaubt.' `
    -Action (New-ScheduledTaskAction -Execute $WriteExe -WorkingDirectory $Dir) `
    -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)) `
    -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) `
    -Settings $settings | Out-Null
Write-Host "Fertig: Installieren ist freigegeben. Was erlaubt ist, steht in $Policy"
