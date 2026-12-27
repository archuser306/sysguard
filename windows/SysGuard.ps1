[CmdletBinding()]
param(
    [string]$ConfigPath = "",
    [string]$JsonOut = "",
    [switch]$NoFs
)

$ErrorActionPreference = "SilentlyContinue"
$score = 100
$findings = @()

function Add-Finding {
    param([int]$Penalty, [string]$Level, [string]$Title, [string[]]$Details)
    $script:score = [Math]::Max(0, $script:score - $Penalty)
    $script:findings += [PSCustomObject]@{
        level   = $Level
        penalty = $Penalty
        title   = $Title
        details = $Details
    }
}

$cfg = @{
    allowed_listen_ports = @(135, 445, 5353, 5355)
    state_dir            = (Join-Path $env:LOCALAPPDATA "SysGuard\state")
}
if ($ConfigPath -and (Test-Path $ConfigPath)) {
    $loaded = Get-Content $ConfigPath -Raw | ConvertFrom-Json
    if ($loaded.allowed_listen_ports) { $cfg.allowed_listen_ports = @($loaded.allowed_listen_ports) }
    if ($loaded.state_dir) { $cfg.state_dir = $loaded.state_dir }
}
New-Item -ItemType Directory -Force -Path $cfg.state_dir | Out-Null

# 1. hosts kontrolu
$hostsFile = "$env:SystemRoot\System32\drivers\etc\hosts"
if (Test-Path $hostsFile) {
    $badHosts = Get-Content $hostsFile | Where-Object { $_ -match "fitgirl|kms|crack|activat|msguides" }
    if ($badHosts) { Add-Finding 15 "HIGH" "hosts dosyasinda supheli satir" ($badHosts | Select-Object -First 5) }
}

# 2. Run / RunOnce / Startup kaliciligi
$runKeys = @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
)
$runHits = @()
foreach ($k in $runKeys) {
    if (Test-Path $k) {
        $props = Get-ItemProperty $k
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -notmatch "^PS" -and $p.Value -match "AppData\\Local\\Temp|Users\\Public|powershell.*-enc|mshta|wscript") {
                $runHits += "$k :: $($p.Name) -> $($p.Value)"
            }
        }
    }
}
if ($runHits) { Add-Finding 20 "CRIT" "Supheli Run/RunOnce girdisi" ($runHits | Select-Object -First 8) }

# 3. Temp klasorunde yeni/calistirilabilir dosyalar
$tempHits = Get-ChildItem $env:TEMP -Recurse -File -Include *.exe,*.ps1,*.vbs,*.js,*.bat -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-7) } |
    Select-Object -ExpandProperty FullName -First 10
if ($tempHits) { Add-Finding 12 "MED" "Son 7 gunde Temp icinde betik/exe" $tempHits }

# 4. Dosya adi taramasi (istege bagli)
$scanned = 0
if (-not $NoFs) {
    $roots = @($env:USERPROFILE, "$env:SystemDrive\ProgramData") | Where-Object { Test-Path $_ }
    $nameRegex = "(?i)\b(kmspico|auto[-_ ]?pico|hwids|crack|keygen|stealer|redline|lumma|xmrig)\b"
    $nameHits = @()
    foreach ($r in $roots) {
        Get-ChildItem $r -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            $scanned++
            if ($_.Name -match $nameRegex -and $_.FullName -notmatch "\\(Microsoft|WindowsApps|Git|node_modules)\\") {
                if ($nameHits.Count -lt 10) { $nameHits += $_.FullName }
            }
        }
    }
    if ($nameHits) { Add-Finding 20 "CRIT" "Supheli dosya adi eslesmesi" $nameHits }
}

# 5. Dinleyen TCP soketleri
$listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -in @("0.0.0.0", "::") -and ($_.LocalPort -notin $cfg.allowed_listen_ports) } |
    ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) (PID $($_.OwningProcess))" }
if ($listeners) { Add-Finding 5 "INFO" "Disa acik TCP dinleyici" ($listeners | Select-Object -First 10) }

$grade = if ($score -ge 90) { "A (Guvenli)" } elseif ($score -ge 75) { "B (Iyi)" } elseif ($score -ge 55) { "C (Dikkat)" } else { "D (Riskli)" }

$snapshot = [PSCustomObject]@{
    ts            = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    score         = $score
    grade         = $grade
    scanned_files = $scanned
    listeners     = @($listeners | Sort-Object -Unique)
    findings      = $findings
}

$lastFile = Join-Path $cfg.state_dir "last_windows.json"
$diffNotes = @()
if (Test-Path $lastFile) {
    $prev = Get-Content $lastFile -Raw | ConvertFrom-Json
    $newPorts = Compare-Object -ReferenceObject @($prev.listeners) -DifferenceObject @($snapshot.listeners) |
        Where-Object SideIndicator -eq "=>" | Select-Object -ExpandProperty InputObject
    if ($newPorts) { $diffNotes += "Yeni soket: $($newPorts -join ', ')" }
    if ($prev.score -ne $snapshot.score) { $diffNotes += "Puan: $($prev.score) -> $($snapshot.score)" }
}

$snapshot | ConvertTo-Json -Depth 5 | Set-Content -Path $lastFile -Encoding UTF8
if ($JsonOut) { $snapshot | ConvertTo-Json -Depth 5 | Set-Content -Path $JsonOut -Encoding UTF8 }

Write-Host "=== SYSGUARD WINDOWS RAPORU ==="
Write-Host "Taranan dosya (yaklasik): $scanned"
Write-Host "Guvenlik Puani: $score/100  [$grade]`n"
if ($diffNotes) { Write-Host "Diff: $($diffNotes -join ' | ')" }
if (-not $findings) {
    Write-Host "Kritik veya supheli bulgu yok."
} else {
    foreach ($f in $findings) {
        Write-Host "[$($f.level)] (-$($f.penalty)) $($f.title)"
        foreach ($d in $f.details) { Write-Host "    $d" }
    }
}
