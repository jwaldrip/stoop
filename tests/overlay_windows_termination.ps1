$ErrorActionPreference = 'Stop'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$base = Join-Path $env:RUNNER_TEMP ("stoop-termination-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null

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
    $process = [Diagnostics.Process]::Start($start)
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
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
    & taskkill.exe /PID $target /F
    if ($LASTEXITCODE -ne 0) { throw "taskkill failed for $victim" }
    if (-not $process.WaitForExit(30000)) { $process.Kill(); throw "stoop did not exit after killing $victim" }
    Wait-Until { -not (Get-Process -Id $commandPid -ErrorAction SilentlyContinue) } 'command process exit'
    try {
        Wait-Until { -not (Get-Process -Id $guardPid -ErrorAction SilentlyContinue) } 'watchdog process exit'
    } catch {
        Write-Host "Watchdog $guardPid remains: $(Get-CimInstance Win32_Process -Filter "ProcessId = $guardPid" | Format-List * | Out-String)"
        if (Test-Path -LiteralPath $guardLog) { Write-Host "Watchdog trace: $(Get-Content -LiteralPath $guardLog -Raw)" }
        if ($err.IsCompleted) { Write-Host "Watchdog diagnostics: $($err.GetAwaiter().GetResult())" }
        throw
    }
    if (Test-Path -LiteralPath $guardLog) { Write-Host "Watchdog trace: $(Get-Content -LiteralPath $guardLog -Raw)" }
    Write-Host "${victim}: stoop stdout $($out.GetAwaiter().GetResult())"
    Write-Host "${victim}: stoop stderr $($err.GetAwaiter().GetResult())"

    $sweep = New-Start $checkout $store "sweep-$victim" '[IO.File]::ReadAllText("source.txt") | Out-Null'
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
    $mapping = @($network | Where-Object { $_ -match '\\\\(?:127\.0\.0\.1|(?:0{1,4}-){7}0{0,3}1\.ipv6-literal\.net)\\ovnfs(?:\s|$)' })
    if ($mapping.Count) { throw "Mapping survived ${victim}: $mapping" }
    Write-Host "TERMINATION_OK $victim"
}
Remove-Item -LiteralPath $base -Recurse -Force
