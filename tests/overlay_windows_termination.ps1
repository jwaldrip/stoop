$ErrorActionPreference = 'Stop'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$base = Join-Path $env:RUNNER_TEMP ("stoop-termination-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$preKillHandles = $env:STOOP_TERMINATION_PRE_KILL_HANDLES -eq '1'

function New-Start([string] $checkout, [string] $store, [string] $key, [string] $command) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = $checkout
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    foreach ($arg in @('run', '--observer', 'overlay', '--root', $checkout, '--store', $store,
            '--key', $key, '--allow-network', '--', (Join-Path $PSHOME 'pwsh.exe'),
            '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) {
        $start.ArgumentList.Add($arg)
    }
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_DEBUG'] = '1'
    $start.Environment['STOOP_REPORT'] = 'off'
    $start.Environment['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    $start.Environment.Remove('RUNNER_TOOL_CACHE') | Out-Null
    $start
}

function Wait-Until([scriptblock] $condition, [string] $description) {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (& $condition) { return }
        Start-Sleep -Milliseconds 100
    }
    throw "Timed out waiting for $description"
}

function Get-HandleExe {
    if ($env:STOOP_TERMINATION_HANDLE -and (Test-Path -LiteralPath $env:STOOP_TERMINATION_HANDLE)) { $env:STOOP_TERMINATION_HANDLE } else { $null }
}

function Write-Handles([string] $label, [int] $processId) {
    $exe = Get-HandleExe
    if (-not $exe) { Write-Host "HANDLES $label pid=$processId unavailable: handle64 not installed"; return }
    Write-Host "HANDLES $label pid=$processId"
    & $exe -accepteula -nobanner -p $processId 2>&1 | Out-String -Width 4096 | Write-Host
}

# Runs once per victim, after the verdict, on pass and on fail. It reads state; it does not change it.
function Write-Capture([string] $victim, [string] $verdict, [int] $serverPid, [int] $guardPid, [int] $commandPid, [DateTime] $launchStart, [string] $launcherErr) {
    Write-Host "CAPTURE victim=$victim verdict=$verdict utc=$([DateTime]::UtcNow.ToString('o'))"
    $launchLocal = $launchStart.ToLocalTime()
    foreach ($name in @('Microsoft-Windows-SMBClient/Connectivity', 'Microsoft-Windows-SMBClient/Operational', 'Microsoft-Windows-SMBClient/Security')) {
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = $name; StartTime = $launchLocal } -ErrorAction Stop)
            Write-Host "CAPTURE_EVENTS log=$name count=$($events.Count)"
            foreach ($event in @($events | Select-Object -First 200)) {
                $first = ($event.Message -split "`r?`n")[0]
                Write-Host "CAPTURE_EVENT log=$name utc=$($event.TimeCreated.ToUniversalTime().ToString('o')) id=$($event.Id) message=$first"
            }
        } catch { Write-Host "CAPTURE_EVENTS log=$name none_or_error $($_.Exception.Message)" }
    }
    $port = [regex]::Match($launcherErr, '(?m)listening on 127\.0\.0\.1:(\d+)').Groups[1].Value
    Write-Host "CAPTURE_PORT victim=$victim server_port=$(if ($port) { $port } else { 'unknown' })"
    if ($port) {
        $lines = @(netstat.exe -ano -p TCP | Where-Object { $_ -match (':{0}\s' -f $port) })
        Write-Host "CAPTURE_NETSTAT port=$port lines=$($lines.Count)"
        $lines | ForEach-Object { Write-Host "CAPTURE_NETSTAT $_" }
    }
    $tree = @{}
    foreach ($pidValue in @($serverPid, $guardPid, $commandPid)) { if ($pidValue) { $tree[[int]$pidValue] = $true } }
    $created = @(Get-CimInstance Win32_Process | Where-Object { $_.CreationDate -ge $launchLocal.AddSeconds(-1) })
    $survivors = @()
    foreach ($proc in $created) {
        $inTree = $tree.ContainsKey([int]$proc.ProcessId) -or $tree.ContainsKey([int]$proc.ParentProcessId)
        $cmd = if ($proc.CommandLine) { $proc.CommandLine.Substring(0, [Math]::Min(200, $proc.CommandLine.Length)) } else { '' }
        Write-Host "CAPTURE_PROCESS pid=$($proc.ProcessId) parent=$($proc.ParentProcessId) name=$($proc.Name) created=$($proc.CreationDate.ToUniversalTime().ToString('o')) tree=$inTree cmd=$cmd"
        if ($inTree -or $proc.Name -in @('conhost.exe', 'stoop.exe', 'pwsh.exe')) { $survivors += $proc }
    }
    foreach ($proc in $survivors) {
        Write-Handles "survivor $($proc.Name)" ([int]$proc.ProcessId)
    }
    Write-Handles 'test-process' $PID
}

foreach ($victim in @('stoop', 'watchdog', 'command')) {
    $case = Join-Path $base $victim
    $checkout = Join-Path $case 'checkout'
    $store = Join-Path $case 'store'
    $signal = Join-Path $case 'command.pid'
    $marker = Join-Path $case '.checkout.stoop-overlay-marker'
    $drivesBefore = @([IO.Directory]::GetLogicalDrives())
    $guardLog = Join-Path $case 'watchdog.log'
    New-Item -ItemType Directory -Path $checkout -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $checkout 'source.txt'), 'unchanged')
    $command = '[IO.File]::ReadAllText("source.txt") | Out-Null; [IO.File]::WriteAllText($env:STOOP_TEST_SIGNAL, $PID); Start-Sleep -Seconds 300'
    $start = New-Start $checkout $store "kill-$victim" $command
    $start.Environment['STOOP_TEST_SIGNAL'] = $signal
    $start.Environment['STOOP_GUARD_DEBUG_FILE'] = $guardLog
    $launchStart = [DateTime]::UtcNow
    $process = [Diagnostics.Process]::Start($start)
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    $guardPid = 0
    $commandPid = 0
    $launcherErr = ''
    $verdict = 'fail'
    try {
        Wait-Until { (Test-Path -LiteralPath $signal) -or $process.HasExited } 'command startup'
        if ($process.HasExited) { throw "stoop exited before $victim test: $($err.GetAwaiter().GetResult())" }
        $commandPid = [int](Get-Content -LiteralPath $signal -Raw)
        $markerLines = @(Get-Content -LiteralPath $marker)
        if ($markerLines.Count -ne 3 -or $markerLines[1] -notmatch '^[A-Z]:$') { throw "Invalid recovery marker: $markerLines" }
        $mappedDrive = $markerLines[1] + '\'
        if ($drivesBefore -contains $mappedDrive) { throw "Overlay reused an existing drive: $mappedDrive" }
        if (@([IO.Directory]::GetLogicalDrives()) -notcontains $mappedDrive) { throw "Overlay drive is absent: $mappedDrive" }
        $children = @(Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -eq $process.Id })
        $guards = @($children | Where-Object { $_.CommandLine -match '__overlay_windows_guard' })
        if ($guards.Count -ne 1) { throw "Expected one watchdog for $victim, found $($guards.Count)" }
        $guardPid = [int]$guards[0].ProcessId
        $target = switch ($victim) { 'stoop' { $process.Id } 'watchdog' { $guardPid } 'command' { $commandPid } }
        if ($preKillHandles) {
            Write-Handles "before-kill server victim=$victim" $process.Id
            Write-Handles "before-kill guard victim=$victim" $guardPid
            Write-Handles "before-kill command victim=$victim" $commandPid
            $exe = Get-HandleExe
            if ($exe) { & $exe -accepteula -nobanner -a $markerLines[1] 2>&1 | Out-String -Width 4096 | Write-Host }
        }
        Write-Host "KILL utc=$([DateTime]::UtcNow.ToString('o')) victim=$victim target=$target server=$($process.Id) guard=$guardPid command=$commandPid"
        & taskkill.exe /PID $target /F
        if ($LASTEXITCODE -ne 0) { throw "taskkill failed for $victim" }
        if (-not $process.WaitForExit(30000)) { $process.Kill(); throw "stoop did not exit after killing $victim" }
        Wait-Until { -not (Get-Process -Id $commandPid -ErrorAction SilentlyContinue) } 'command process exit'
        try {
            Wait-Until { -not (Get-Process -Id $guardPid -ErrorAction SilentlyContinue) } 'watchdog process exit'
        } catch {
            if (Test-Path -LiteralPath $guardLog) { Write-Host "Watchdog trace: $(Get-Content -LiteralPath $guardLog -Raw)" }
            throw
        }
        if (Test-Path -LiteralPath $guardLog) { Write-Host "Watchdog trace: $(Get-Content -LiteralPath $guardLog -Raw)" }
        $launcherOut = $out.GetAwaiter().GetResult()
        $launcherErr = $err.GetAwaiter().GetResult()
        Write-Host "${victim}: stoop stdout $launcherOut"
        Write-Host "${victim}: stoop stderr $launcherErr"
        Write-Host "${victim}: stdio closed utc=$([DateTime]::UtcNow.ToString('o'))"

        $sweep = New-Start $checkout $store "sweep-$victim" '[IO.File]::ReadAllText("source.txt") | Out-Null'
        $sweep.Environment['STOOP_GUARD_DEBUG_FILE'] = $guardLog
        $sweepProcess = [Diagnostics.Process]::Start($sweep)
        $sweepOut = $sweepProcess.StandardOutput.ReadToEndAsync()
        $sweepErr = $sweepProcess.StandardError.ReadToEndAsync()
        if (-not $sweepProcess.WaitForExit(30000)) { $sweepProcess.Kill(); throw "sweep hung after $victim" }
        $sweepOutput = $sweepOut.GetAwaiter().GetResult()
        $sweepErrors = $sweepErr.GetAwaiter().GetResult()
        Write-Host "${victim}: sweep $sweepOutput $sweepErrors"
        if ($sweepProcess.ExitCode -ne 0 -or $sweepErrors -notmatch 'stoop: recorded') { throw "Sweep failed after $victim" }
        if ([IO.File]::ReadAllText((Join-Path $checkout 'source.txt')) -ne 'unchanged') { throw "Checkout changed after $victim" }
        if (Test-Path -LiteralPath $marker) { throw "Marker survived $victim" }
        $drivesAfter = @([IO.Directory]::GetLogicalDrives())
        if ($drivesAfter -contains $mappedDrive) { throw "Drive survived ${victim}: $mappedDrive; drives: $drivesAfter" }
        $network = @(net.exe use)
        Write-Host "${victim}: network mappings after sweep: $($network -join ' | ')"
        $mapping = @($network | Where-Object { $_ -match '\\\\127\.0\.0\.1\\ovnfs(?:\s|$)' })
        if ($mapping.Count) { throw "Mapping survived ${victim}: $mapping" }
        $verdict = 'pass'
        Write-Host "TERMINATION_OK $victim"
    } finally {
        Write-Capture $victim $verdict $process.Id $guardPid $commandPid $launchStart $launcherErr
    }
}
Remove-Item -LiteralPath $base -Recurse -Force
