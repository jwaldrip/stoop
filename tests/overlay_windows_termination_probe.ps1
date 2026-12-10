$ErrorActionPreference = 'Stop'
$logs = Join-Path $env:RUNNER_TEMP 'termination-probe-logs'
New-Item -ItemType Directory -Path $logs -Force | Out-Null
$attemptLimitMs = 120000
$failed = 0
$completed = 0
$timeouts = 0

function Print-File([string] $label, [string] $path) {
    if (Test-Path -LiteralPath $path) {
        Write-Host "PROBE_FILE_BEGIN $label $path"
        Get-Content -LiteralPath $path | Write-Host
        Write-Host "PROBE_FILE_END $label"
    }
}

function Get-Descendants([int] $rootPid) {
    $all = @(Get-CimInstance Win32_Process)
    $ids = [Collections.Generic.HashSet[int]]::new()
    $pending = [Collections.Generic.Queue[int]]::new()
    $pending.Enqueue($rootPid)
    while ($pending.Count -gt 0) {
        $current = $pending.Dequeue()
        if (-not $ids.Add($current)) { continue }
        foreach ($child in $all | Where-Object { $_.ParentProcessId -eq $current }) {
            $pending.Enqueue([int]$child.ProcessId)
        }
    }
    @($all | Where-Object { $ids.Contains([int]$_.ProcessId) })
}

function Capture-Timeout([int] $number, [int] $rootPid, [string] $attemptDir) {
    $report = Join-Path $logs ("attempt-{0:D3}-timeout.txt" -f $number)
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add("PROBE_TIMEOUT utc=$([DateTime]::UtcNow.ToString('o')) attempt=$number limit_ms=$attemptLimitMs root=$rootPid")
    $tree = @(Get-Descendants $rootPid)
    $lines.Add("PROCESS_TREE $($tree | Select-Object ProcessId,ParentProcessId,Name,CommandLine,HandleCount | Format-List | Out-String -Width 4096)")
    $lines.Add("NETSTAT $(netstat.exe -ano -p TCP | Out-String -Width 4096)")
    try { $lines.Add("SMB_CONNECTION $(Get-SmbConnection -ErrorAction Stop | Format-List * | Out-String -Width 4096)") } catch { $lines.Add("SMB_CONNECTION_ERROR $_") }
    $lines.Add("NET_USE $(net.exe use | Out-String -Width 4096)")
    $guardLogs = @(Get-ChildItem -LiteralPath $attemptDir -Filter 'watchdog.log' -File -Recurse -ErrorAction SilentlyContinue)
    foreach ($guardLog in $guardLogs) { $lines.Add("GUARD_LOG $($guardLog.FullName)`n$(Get-Content -LiteralPath $guardLog.FullName -Raw)") }
    if ($env:STOOP_TERMINATION_HANDLE -and (Test-Path -LiteralPath $env:STOOP_TERMINATION_HANDLE)) {
        foreach ($process in $tree | Where-Object { $_.Name -eq 'stoop.exe' }) {
            $lines.Add("STOOP_HANDLES pid=$($process.ProcessId)`n$(& $env:STOOP_TERMINATION_HANDLE -accepteula -a -p $process.ProcessId 2>&1 | Out-String -Width 4096)")
        }
    } else { $lines.Add('STOOP_HANDLES unavailable: handle.exe not installed') }
    $lines | Set-Content -LiteralPath $report
    & taskkill.exe /PID $rootPid /T /F 2>&1 | Add-Content -LiteralPath $report
    foreach ($process in $tree | Where-Object { $_.Name -eq 'stoop.exe' }) {
        if (Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue) {
            & taskkill.exe /PID $process.ProcessId /F 2>&1 | Add-Content -LiteralPath $report
        }
    }
    Print-File 'timeout' $report
}

for ($attempt = 1; $attempt -le 1; $attempt++) {
    $started = [DateTime]::UtcNow
    $attemptDir = Join-Path $logs ("attempt-{0:D3}-work" -f $attempt)
    New-Item -ItemType Directory -Path $attemptDir -Force | Out-Null
    $stdout = Join-Path $logs ("attempt-{0:D3}-stdout.txt" -f $attempt)
    $stderr = Join-Path $logs ("attempt-{0:D3}-stderr.txt" -f $attempt)
    $savedTemp = $env:RUNNER_TEMP
    try {
        $env:RUNNER_TEMP = $attemptDir
        $process = Start-Process -FilePath (Join-Path $PSHOME 'pwsh.exe') -ArgumentList @(
            '-NoLogo', '-NoProfile', '-NonInteractive', '-File',
            ('"' + (Join-Path $env:GITHUB_WORKSPACE 'tests\overlay_windows_termination.ps1') + '"')
        ) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -NoNewWindow
    } finally {
        $env:RUNNER_TEMP = $savedTemp
    }
    Write-Host "PROBE_ATTEMPT_START shard=$env:PROBE_SHARD attempt=$attempt utc=$($started.ToString('o')) pid=$($process.Id) limit_ms=$attemptLimitMs"
    $inTime = $process.WaitForExit($attemptLimitMs)
    $completed++
    if (-not $inTime) {
        $timeouts++
        Capture-Timeout $attempt $process.Id $attemptDir
    }
    if (-not $process.HasExited) { $process.Kill($true) }
    $process.WaitForExit()
    $elapsedMs = [int]([DateTime]::UtcNow - $started).TotalMilliseconds
    if (-not $inTime) {
        Write-Host "PROBE_ATTEMPT_TIMEOUT shard=$env:PROBE_SHARD attempt=$attempt utc=$([DateTime]::UtcNow.ToString('o')) elapsed_ms=$elapsedMs"
        Print-File 'stdout' $stdout
        Print-File 'stderr' $stderr
        break
    }
    if ($process.ExitCode -ne 0) {
        $failed++
        Write-Host "PROBE_ATTEMPT_FAILURE shard=$env:PROBE_SHARD attempt=$attempt utc=$([DateTime]::UtcNow.ToString('o')) elapsed_ms=$elapsedMs exit=$($process.ExitCode)"
        Print-File 'stdout' $stdout
        Print-File 'stderr' $stderr
        break
    }
    $samples = @(Get-ChildItem -LiteralPath $attemptDir -Filter 'samples.log' -File -Recurse -ErrorAction SilentlyContinue)
    foreach ($sample in $samples) {
        $destination = Join-Path $logs ("attempt-{0:D3}-{1}-samples.txt" -f $attempt, $sample.Directory.Parent.Name)
        Copy-Item -LiteralPath $sample.FullName -Destination $destination
    }
    Write-Host "PROBE_ATTEMPT_PASS shard=$env:PROBE_SHARD attempt=$attempt utc=$([DateTime]::UtcNow.ToString('o')) elapsed_ms=$elapsedMs"
}
Write-Host "PROBE_SHARD_SUMMARY shard=$env:PROBE_SHARD attempts=$completed failures=$failed timeouts=$timeouts"
if ($failed -or $timeouts) { exit 1 }
