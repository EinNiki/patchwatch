# patchwatch-agent für Windows (x64; ab Windows 10 / Server 2016): installieren, aktualisieren, entfernen.
# In einer PowerShell "Als Administrator":
#
#   powershell -ExecutionPolicy Bypass -File install.ps1 -ServerUrl https://patchwatch.example.org
#   powershell -ExecutionPolicy Bypass -File install.ps1              (aktualisieren; Einstellungen und Token bleiben)
#   powershell -ExecutionPolicy Bypass -File install.ps1 -NewToken    (nach "Token erneuern")
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
#
# Der Agent meldet nur: Windows-Version, installierte Software, offene Updates, ausstehender Neustart. Er ändert nichts am
# System, öffnet keinen Port und läuft ohne Administratorrechte (Konto "Lokaler Dienst") über zwei geplante Aufgaben.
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
    # Selbst gebautes Programm statt des veröffentlichten.
    [string]$ExePath,
    # Dazu passendes switch.ps1 (sonst fehlt der Befehl zum Wechseln).
    [string]$SwitchPath,
    # http:// erlauben (nur für Tests).
    [switch]$InsecureHttp,
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Das trägt der Release-Lauf ein: Wer diesem Skript vertraut, bekommt genau das dazugehörige Programm.
$Version = ''
$ExeSha256 = ''
$SwitchSha256 = ''

$Dir = Join-Path $env:ProgramW6432 'patchwatch'
$Exe = Join-Path $Dir 'patchwatch-agent.exe'
$Config = Join-Path $Dir 'agent.toml'
$Token = Join-Path $Dir 'token'
$State = Join-Path $Dir 'state'
$ReportTask = 'patchwatch-agent'
$CheckinTask = 'patchwatch-agent-checkin'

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

function Get-Program([string]$Target) {
    if ($ExePath) {
        Copy-Item -LiteralPath $ExePath -Destination $Target
        return
    }
    if (-not $Version -or $ExeSha256 -notmatch '^[0-9a-f]{64}$') {
        throw 'Dieses Skript stammt nicht aus einem Release. install.ps1 von der Release-Seite laden oder -ExePath angeben.'
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    # Die Fortschrittsanzeige bremst den Download in Windows PowerShell stark.
    $ProgressPreference = 'SilentlyContinue'
    $url = "https://github.com/EinNiki/patchwatch/releases/download/$Version/patchwatch-agent-x86_64-windows.exe"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $Target
    if ((Get-FileHash -LiteralPath $Target -Algorithm SHA256).Hash -ne $ExeSha256) {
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

function Register-Agent([string]$Name, [string]$Description, [string]$Arguments, $Triggers) {
    $action = @{ Execute = $Exe; WorkingDirectory = $Dir }
    if ($Arguments) { $action.Argument = $Arguments }
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
    Register-ScheduledTask -TaskName $Name -Description $Description -Force `
        -Action (New-ScheduledTaskAction @action) `
        -Trigger $Triggers `
        -Principal (New-ScheduledTaskPrincipal -UserId $LocalService -LogonType ServiceAccount -RunLevel Limited) `
        -Settings $settings | Out-Null
}

if ($Uninstall) {
    # Im selben Ordner kann ein zweites, unabhängiges Programm liegen. Es räumt selbst auf.
    if (Get-ScheduledTask -TaskName 'patchwatch-agent-write' -ErrorAction SilentlyContinue) {
        throw 'Zuerst den Write-Agent entfernen: switch.cmd read'
    }
    Stop-Agent
    foreach ($name in $ReportTask, $CheckinTask) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $Dir) { Remove-Item -LiteralPath $Dir -Recurse -Force }
    Write-Host 'patchwatch-agent ist entfernt. Den Host in der Weboberfläche unter Agents löschen.'
    return
}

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
try {
    Get-Program $new
    Stop-Agent
    Move-Item -LiteralPath $new -Destination $Exe -Force
} finally {
    Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
    # Bricht ein Update ab, läuft der bisherige Agent weiter.
    Get-ScheduledTask -TaskName $ReportTask, $CheckinTask -ErrorAction SilentlyContinue | Enable-ScheduledTask | Out-Null
}

# Befehl zum Wechseln zwischen "nur lesen" und "auch installieren". Er tut nichts, bis ihn jemand aufruft.
$switchFile = Join-Path $Dir 'switch.ps1'
$newSwitch = "$switchFile.new"
try {
    if ($SwitchPath) {
        Copy-Item -LiteralPath $SwitchPath -Destination $newSwitch
    } elseif (-not $ExePath) {
        Invoke-WebRequest -UseBasicParsing -OutFile $newSwitch -Uri "https://github.com/EinNiki/patchwatch/releases/download/$Version/switch.ps1"
        if ((Get-FileHash -LiteralPath $newSwitch -Algorithm SHA256).Hash -ne $SwitchSha256) { throw 'Die Prüfsumme von switch.ps1 stimmt nicht.' }
    }
    if (Test-Path -LiteralPath $newSwitch) {
        Move-Item -LiteralPath $newSwitch -Destination $switchFile -Force
        [IO.File]::WriteAllText((Join-Path $Dir 'switch.cmd'),
            "@powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0switch.ps1`" %*`r`n")
    }
} catch {
    Write-Warning "Der Befehl zum Wechseln fehlt: $_"
} finally {
    Remove-Item -LiteralPath $newSwitch -Force -ErrorAction SilentlyContinue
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
