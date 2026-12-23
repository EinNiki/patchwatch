# Installer-Test auf echtem Windows (CI, als Administrator): installieren, Bericht empfangen, Rechte, Update, entfernen.
# Der Gegenpart ist ein kleiner HTTP-Server in einem Hintergrundjob, der jeden Bericht in eine Datei schreibt.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$WriteExe)
$ErrorActionPreference = 'Stop'
$install = Join-Path $PSScriptRoot '..\dist\install.ps1'
$switchScript = Join-Path $PSScriptRoot '..\..\agent-write\dist\switch.ps1'
$Exe = (Resolve-Path $Exe).ProviderPath
$WriteExe = (Resolve-Path $WriteExe).ProviderPath
$work = Join-Path $env:TEMP "patchwatch-test-$PID"
$dir = Join-Path $env:ProgramW6432 'patchwatch'
$url = 'http://127.0.0.1:18096'
New-Item -ItemType Directory -Path $work | Out-Null
$tokenFile = Join-Path $work 'token'
$token = 'ci-token-0123456789abcdef'
[IO.File]::WriteAllText($tokenFile, $token)

# Was bisher geschah; bei einem Fehler steht es als Hinweis am CI-Lauf, auch für Leser ohne Zugriff auf das Protokoll.
$script:story = New-Object Collections.Generic.List[string]
function Write-Step([string]$Text) {
    $script:story.Add($Text)
    Write-Host $Text
}

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FEHLER: $Message" }
    Write-Step "ok: $Message"
}

# Gibt dem Write-Agent einen Auftrag und wartet auf das Ergebnis, das er unter dem Systemkonto erreicht hat.
function Invoke-Order([string]$Action, [string[]]$Packages = @()) {
    Remove-Item "$work\result.json" -ErrorAction SilentlyContinue
    $job = @{ job = @{ id = 7; action = $Action; packages = $Packages } } | ConvertTo-Json -Depth 4 -Compress
    [IO.File]::WriteAllText("$work\job.tmp", $job)
    Move-Item "$work\job.tmp" "$work\job"
    $deadline = (Get-Date).AddMinutes(15)
    while (-not (Test-Path "$work\result.json")) {
        if ((Get-Date) -gt $deadline) {
            Get-ChildItem "$dir\write-state" -File | ForEach-Object {
                Write-Step "$($_.Name): $(Get-Content $_.FullName -Raw -ErrorAction SilentlyContinue)"
            }
            Get-Process | Where-Object { $_.ProcessName -match 'winget|patchwatch|msi|WinMerge|powershell' } |
                ForEach-Object { Write-Step "Prozess: $($_.ProcessName) $($_.Id)" }
            throw "kein Ergebnis für $Action"
        }
        Start-Sleep -Seconds 1
    }
    $result = [IO.File]::ReadAllText("$work\result.json") | ConvertFrom-Json
    Write-Step "--- $Action $Packages -> ok=$($result.ok) code=$($result.exit_code) reason=$($result.reason) $($result.detail)"
    Write-Step $result.output
    $result
}

$server = Start-Job -ArgumentList $url, $work, $token {
    param($url, $work, $token)
    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add("$url/")
    $listener.Start()
    New-Item -ItemType File -Path "$work\ready" | Out-Null
    while ($true) {
        $context = $listener.GetContext()
        $reader = New-Object IO.StreamReader($context.Request.InputStream, [Text.Encoding]::UTF8)
        $body = $reader.ReadToEnd()
        $reply = '{"report_requested":false}'
        if ($context.Request.Headers['Authorization'] -ne "Bearer $token") {
            $context.Response.StatusCode = 401
        } elseif ($context.Request.Url.AbsolutePath -eq '/api/v1/report') {
            [IO.File]::WriteAllText("$work\report.json", $body)
            $reply = '{"need_packages":false}'
        } elseif ($context.Request.Url.AbsolutePath -eq '/api/v1/agent/patch/next') {
            # Gibt den Auftrag aus der Datei "job" genau einmal aus.
            [IO.File]::WriteAllText("$work\offer.json", $body)
            $reply = '{"job":null}'
            if (Test-Path "$work\job") {
                $reply = [IO.File]::ReadAllText("$work\job")
                Remove-Item "$work\job"
            }
        } elseif ($context.Request.Url.AbsolutePath -like '/api/v1/agent/patch/*/result') {
            [IO.File]::WriteAllText("$work\result.tmp", $body)
            Move-Item "$work\result.tmp" "$work\result.json" -Force
        } else {
            New-Item -ItemType File -Force -Path "$work\checkin" | Out-Null
        }
        $bytes = [Text.Encoding]::UTF8.GetBytes($reply)
        $context.Response.ContentType = 'application/json'
        $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        $context.Response.Close()
    }
}

try {
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Test-Path "$work\ready")) {
        if ((Get-Date) -gt $deadline) { Receive-Job $server; throw 'Testserver startet nicht' }
        Start-Sleep -Milliseconds 200
    }

    & $install -ServerUrl $url -InsecureHttp -TokenFile $tokenFile -ExePath $Exe -SwitchPath $switchScript 3>&1 | ForEach-Object { Write-Step "install.ps1: $_" }
    $report = [IO.File]::ReadAllText("$work\report.json") | ConvertFrom-Json
    Write-Host "Bericht: $($report.os.pretty_name), $(@($report.packages).Count) Programme, Updates: $(if ($null -eq $report.updates) { 'unbekannt' } else { @($report.updates).Count })"
    Assert ($report.os.id -eq 'windows') 'der Bericht nennt Windows'
    Assert ($report.hostname -eq $env:COMPUTERNAME) 'der Bericht nennt den Rechnernamen'
    Assert (@($report.packages).Count -gt 0) 'der Bericht enthält Software'

    $acl = (Get-Acl "$dir\token").Access | ForEach-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    }
    Assert ((($acl | Sort-Object -Unique) -join ',') -eq 'S-1-5-18,S-1-5-19,S-1-5-32-544') 'den Token lesen nur System, Administratoren und der Agent'
    foreach ($name in 'patchwatch-agent', 'patchwatch-agent-checkin') {
        $principal = (Get-ScheduledTask -TaskName $name).Principal
        Assert ($principal.RunLevel -eq 'Limited') "$name läuft ohne Administratorrechte"
    }
    $deadline = (Get-Date).AddMinutes(3)
    while (-not (Test-Path "$work\checkin") -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    Assert (Test-Path "$work\checkin") 'der Agent fragt von selbst nach'

    Remove-Item "$work\report.json"
    & $install -ExePath $Exe -SwitchPath $switchScript 3>&1 | ForEach-Object { Write-Step "install.ps1: $_" }
    Assert (Test-Path "$work\report.json") 'nach dem Update meldet er mit den bisherigen Einstellungen'

    # --- Write: ohne ausdrücklichen Wunsch gibt es ihn nicht, dann arbeitet er wirklich als System ---
    Assert (-not (Get-ScheduledTask -TaskName 'patchwatch-agent-write' -ErrorAction SilentlyContinue)) 'von Haus aus read-only'
    # So, wie es Anwender aufrufen: über den Befehl, den der Installer bereitgelegt hat.
    Assert (Test-Path "$dir\switch.cmd") 'der Befehl zum Wechseln liegt bereit'
    & "$dir\switch.cmd" write -ExePath $WriteExe
    Assert ((Get-ScheduledTask -TaskName 'patchwatch-agent-write').Principal.UserId -in 'SYSTEM', 'S-1-5-18') 'der Write-Agent läuft als System'
    $acl = (Get-Acl "$dir\write-state").Access | ForEach-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    }
    Assert ((($acl | Sort-Object -Unique) -join ',') -eq 'S-1-5-18,S-1-5-32-544') 'an seinen Zustand kommen nur System und Administratoren'

    $result = Invoke-Order 'remove' 'WinMerge.WinMerge'
    Assert ($result.reason -eq 'action_not_allowed') 'Entfernen ist von Haus aus nicht erlaubt'
    $result = Invoke-Order 'refresh'
    Assert $result.ok 'die Suche nach Windows-Updates klappt'
    $result = Invoke-Order 'install' 'Patchwatch.GibtEsNicht'
    Assert ($result.reason -eq 'package_not_found') 'unbekannte Software wird erkannt'

    $installed = { @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'WinMerge*' }).Count -gt 0 }
    Assert (-not (& $installed)) 'WinMerge ist vorher nicht da'
    $result = Invoke-Order 'install' 'WinMerge.WinMerge'
    Assert ($result.ok -and (& $installed)) 'WinMerge ist für alle Benutzer installiert'
    $result = Invoke-Order 'install' 'WinMerge.WinMerge'
    Assert ($result.ok -and $result.reason -eq 'nothing_to_do') 'ein zweites Mal gibt es nichts zu tun'

    [IO.File]::WriteAllText("$dir\write.toml", 'allow = ["install", "remove"]')
    & $install -ExePath $Exe -SwitchPath $switchScript 3>&1 | ForEach-Object { Write-Step "install.ps1: $_" }
    & "$dir\switch.cmd" write -ExePath $WriteExe
    Assert ([IO.File]::ReadAllText("$dir\write.toml") -eq 'allow = ["install", "remove"]') 'Updates beider Agents lassen die Freigabe stehen'
    $result = Invoke-Order 'remove' 'WinMerge.WinMerge'
    Assert ($result.ok -and -not (& $installed)) 'WinMerge ist wieder entfernt'

    $refused = $false
    try { & $install -Uninstall } catch { $refused = $true }
    Assert ($refused -and (Test-Path "$dir\token")) 'der Read-Agent lässt sich nicht unter dem Write-Agent weg entfernen'
    & "$dir\switch.cmd" read *>&1 | ForEach-Object { Write-Step "switch: $_" }
    Write-Step "zuletzt gemeldet: $([IO.File]::ReadAllText("$work\offer.json"))"
    Assert (([IO.File]::ReadAllText("$work\offer.json") -replace '\s') -eq '{"allow":[]}') 'der Host hat sich als Write abgemeldet'
    Assert (-not (Test-Path "$dir\patchwatch-agent-write.exe") -and -not (Get-ScheduledTask -TaskName 'patchwatch-agent-write' -ErrorAction SilentlyContinue)) 'der Write-Agent ist weg'
    Assert ([bool](Get-ScheduledTask -TaskName 'patchwatch-agent')) 'der Read-Agent bleibt'

    & $install -Uninstall
    Assert (-not (Test-Path $dir)) 'der Programmordner ist weg'
    Assert (-not (Get-ScheduledTask -TaskName 'patchwatch-agent*' -ErrorAction SilentlyContinue)) 'die Aufgaben sind weg'
} catch {
    $text = "$_`n$($_.ScriptStackTrace)`n" + ($script:story -join "`n")
    if ($text.Length -gt 3500) { $text = "$_`n[...]`n" + $text.Substring($text.Length - 3000) }
    Write-Host "::error title=Installer-Test::$($text.Replace('%', '%25').Replace("`r", '').Replace("`n", '%0A'))"
    throw
} finally {
    Stop-Job $server
    Remove-Job $server -Force
    Remove-Item $work -Recurse -Force
}
