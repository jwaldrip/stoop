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

function Start-TerminationProbe([string] $case, [string] $victim, [int] $serverPid, [int] $guardPid, [int] $commandPid, [string] $drive) {
    $probeDir = Join-Path $case 'probe'
    New-Item -ItemType Directory -Path $probeDir | Out-Null
    $port = 0
    try {
        $listener = @(Get-NetTCPConnection -State Listen -OwningProcess $serverPid -ErrorAction Stop | Where-Object { $_.LocalAddress -eq '127.0.0.1' })
        if ($listener.Count -eq 1) { $port = [int]$listener[0].LocalPort }
        Write-Host "PROBE_LISTENERS victim=$victim server=$serverPid listeners=$($listener | Format-Table -AutoSize | Out-String)"
    } catch {
        Write-Host "PROBE_LISTENERS_ERROR victim=$victim $_"
    }
    $started = [DateTime]::UtcNow
    $job = Start-Job -ArgumentList $probeDir, $victim, $serverPid, $guardPid, $commandPid, $port, $drive -ScriptBlock {
        param($probeDir, $victim, $serverPid, $guardPid, $commandPid, $port, $drive)
        $ErrorActionPreference = 'Continue'
        $sampleFile = Join-Path $probeDir 'samples.log'
        function Stamp([string] $message) {
            [IO.File]::AppendAllText($sampleFile, "PROBE_SAMPLE utc=$([DateTime]::UtcNow.ToString('o')) victim=$victim $message`r`n")
        }
        function Processes {
            $filter = "ProcessId = $serverPid OR ProcessId = $guardPid OR ProcessId = $commandPid OR ParentProcessId = $serverPid OR ParentProcessId = $commandPid"
            Get-CimInstance Win32_Process -Filter $filter -ErrorAction Continue |
                Select-Object ProcessId, ParentProcessId, Name, CommandLine, HandleCount | Format-List | Out-String -Width 4096
        }
        function Sockets {
            $lines = @(netstat.exe -ano -p TCP)
            if ($port -gt 0) {
                $lines | Where-Object { $_ -match (':{0}\s' -f $port) }
            } else {
                $lines | Where-Object { $_ -match '\s(LISTENING|ESTABLISHED)\s' -and $_ -match '127\.0\.0\.1' }
            }
        }
        Stamp "BEFORE_KILL server=$serverPid guard=$guardPid command=$commandPid port=$port"
        Stamp "PROCESSES $(Processes)"
        Stamp "NETSTAT $(Sockets | Out-String -Width 4096)"
        if ($env:STOOP_TERMINATION_HANDLE -and (Test-Path -LiteralPath $env:STOOP_TERMINATION_HANDLE)) {
            Stamp "GUARD_HANDLES_BEFORE $(& $env:STOOP_TERMINATION_HANDLE -accepteula -a -p $guardPid 2>&1 | Out-String -Width 4096)"
            Stamp "DRIVE_HANDLES_BEFORE $(& $env:STOOP_TERMINATION_HANDLE -accepteula -a -nobanner $drive 2>&1 | Out-String -Width 4096)"
        } else {
            Stamp 'GUARD_HANDLES_BEFORE unavailable: handle.exe not installed'
        }
        [IO.File]::WriteAllText((Join-Path $probeDir 'ready'), 'ready')
        $trigger = Join-Path $probeDir 'kill'
        $waitUntil = [DateTime]::UtcNow.AddSeconds(30)
        while (-not (Test-Path -LiteralPath $trigger) -and [DateTime]::UtcNow -lt $waitUntil) {
            Start-Sleep -Milliseconds 50
        }
        if (-not (Test-Path -LiteralPath $trigger)) { Stamp 'KILL_TRIGGER_MISSING'; return }
        $begin = [DateTime]::UtcNow
        $until = $begin.AddSeconds(12)
        $first = $true
        $afterTimeout = $false
        do {
            Stamp "NETSTAT $(Sockets | Out-String -Width 4096)"
            Stamp "PROCESSES $(Processes)"
            if ($first) {
                if ($env:STOOP_TERMINATION_HANDLE -and (Test-Path -LiteralPath $env:STOOP_TERMINATION_HANDLE)) {
                    Stamp "GUARD_HANDLES_AFTER $(& $env:STOOP_TERMINATION_HANDLE -accepteula -a -p $guardPid 2>&1 | Out-String -Width 4096)"
                }
                try {
                    if ($port -gt 0) {
                        $tcp = @(Get-NetTCPConnection -LocalPort $port -ErrorAction SilentlyContinue) +
                            @(Get-NetTCPConnection -RemotePort $port -ErrorAction SilentlyContinue)
                    } else {
                        $tcp = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.LocalAddress -eq '127.0.0.1' -or $_.RemoteAddress -eq '127.0.0.1' })
                    }
                    Stamp "GET_NET_TCP_CONNECTION $($tcp | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Format-Table -AutoSize | Out-String -Width 4096)"
                } catch { Stamp "GET_NET_TCP_CONNECTION_ERROR $_" }
                $first = $false
            }
            if (-not $afterTimeout -and [DateTime]::UtcNow -ge $begin.AddSeconds(5)) {
                try { Stamp "SMB_AT_5S $(Get-SmbConnection -ErrorAction Stop | Format-List * | Out-String -Width 4096)" } catch { Stamp "SMB_AT_5S_ERROR $_" }
                Stamp "NET_USE_AT_5S $(net.exe use | Out-String -Width 4096)"
                if ($env:STOOP_TERMINATION_HANDLE -and (Test-Path -LiteralPath $env:STOOP_TERMINATION_HANDLE)) {
                    Stamp "DRIVE_HANDLES_AT_5S $(& $env:STOOP_TERMINATION_HANDLE -accepteula -a -nobanner $drive 2>&1 | Out-String -Width 4096)"
                }
                $afterTimeout = $true
            }
            Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $until)
        Stamp 'SAMPLING_FINISHED'
    }
    Wait-Until { (Test-Path -LiteralPath (Join-Path $probeDir 'ready')) -or $job.State -ne 'Running' } 'termination probe startup'
    if ($job.State -ne 'Running') {
        Receive-Job $job
        throw "Termination probe exited before $victim"
    }
    [pscustomobject]@{ Job = $job; Dir = $probeDir; Started = $started; Port = $port }
}

function Finish-TerminationProbe($probe, [string] $victim, [bool] $failed) {
    if (-not $failed) {
        Stop-Job $probe.Job -ErrorAction SilentlyContinue
        Remove-Job $probe.Job -Force -ErrorAction SilentlyContinue
        return
    }
    Write-Host "PROBE_FAILURE_DIAGNOSTICS victim=$victim port=$($probe.Port) started=$($probe.Started.ToString('o'))"
    Wait-Job $probe.Job -Timeout 25 | Out-Null
    if ($probe.Job.State -eq 'Running') { Stop-Job $probe.Job }
    Receive-Job $probe.Job -ErrorAction Continue | Write-Host
    Remove-Job $probe.Job -Force -ErrorAction SilentlyContinue
    $sampleFile = Join-Path $probe.Dir 'samples.log'
    if (Test-Path -LiteralPath $sampleFile) { Get-Content -LiteralPath $sampleFile | Write-Host }
    try { Write-Host "PROBE_NET_USE $(@(net.exe use) -join ' | ')" } catch { Write-Host "PROBE_NET_USE_ERROR $_" }
    $guardLog = Join-Path (Split-Path -Parent $probe.Dir) 'watchdog.log'
    if (Test-Path -LiteralPath $guardLog) { Write-Host "PROBE_GUARD_LOG $(Get-Content -LiteralPath $guardLog -Raw)" }
    try { Write-Host "PROBE_SMB_CONNECTION $(Get-SmbConnection -ErrorAction Stop | Format-List * | Out-String -Width 4096)" } catch { Write-Host "PROBE_SMB_CONNECTION_ERROR $_" }
    foreach ($name in @('Microsoft-Windows-SMBClient/Connectivity', 'Microsoft-Windows-SMBClient/Operational', 'Microsoft-Windows-SMBClient/Security')) {
        try {
            $events = Get-WinEvent -FilterHashtable @{ LogName = $name; StartTime = $probe.Started.ToLocalTime() } -ErrorAction Stop
            $selected = @($events | Where-Object { $_.Message -match '127\.0\.0\.1' -or $_.Id -eq 30809 })
            Write-Host "PROBE_SMB_EVENT_COUNT log=$name matched=$($selected.Count) total=$(@($events).Count)"
            foreach ($event in $selected | Select-Object -First 80) {
                Write-Host "PROBE_SMB_EVENT log=$name utc=$($event.TimeCreated.ToUniversalTime().ToString('o')) id=$($event.Id) message=$($event.Message)"
            }
        } catch { Write-Host "PROBE_SMB_EVENT_ERROR log=$name $_" }
    }
}


foreach ($victim in @('stoop', 'watchdog', 'command')) {
    if ($env:STOOP_TERMINATION_PROBE) { Write-Host "PROBE_CASE_START victim=$victim utc=$([DateTime]::UtcNow.ToString('o'))" }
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
    $probe = $null
    $probeFailed = $true
    if ($env:STOOP_TERMINATION_PROBE) { $probe = Start-TerminationProbe $case $victim $process.Id $guardPid $commandPid $markerLines[1] }
    if ($probe) {
        Write-Host "PROBE_BEFORE_KILL utc=$([DateTime]::UtcNow.ToString('o')) victim=$victim drive=$mappedDrive"
        Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CreationDate,Name,CommandLine |
            Format-List | Out-String -Width 4096 | Write-Host
    }
    try {
    if ($probe) {
        $killTime = [DateTime]::UtcNow.ToString('o')
        Write-Host "PROBE_KILL utc=$killTime victim=$victim target=$target server=$($process.Id) guard=$guardPid command=$commandPid port=$($probe.Port)"
        [IO.File]::WriteAllText((Join-Path $probe.Dir 'kill'), $killTime)
    }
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
    if ($probe) { $sweep.Environment['STOOP_GUARD_DEBUG_FILE'] = $guardLog }
    $sweepProcess = [Diagnostics.Process]::Start($sweep)
    $sweepOut = $sweepProcess.StandardOutput.ReadToEndAsync()
    $sweepErr = $sweepProcess.StandardError.ReadToEndAsync()
    if (-not $sweepProcess.WaitForExit(30000)) { $sweepProcess.Kill(); throw "sweep hung after $victim" }
    $sweepOutput = $sweepOut.GetAwaiter().GetResult()
    $sweepErrors = $sweepErr.GetAwaiter().GetResult()
    if ($probe -and ($sweepProcess.ExitCode -ne 0 -or $sweepErrors -notmatch 'stoop: recorded')) {
        Write-Host "PROBE_SWEEP_FAILURE_SNAPSHOT utc=$([DateTime]::UtcNow.ToString('o')) victim=$victim drive=$mappedDrive"
        Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CreationDate,Name,CommandLine |
            Format-List | Out-String -Width 4096 | Write-Host
        if ($env:STOOP_TERMINATION_HANDLE -and (Test-Path -LiteralPath $env:STOOP_TERMINATION_HANDLE)) {
            & $env:STOOP_TERMINATION_HANDLE -accepteula -a -nobanner $markerLines[1] 2>&1 | Out-String -Width 4096 | Write-Host
        } else { Write-Host 'PROBE_DRIVE_HANDLES unavailable: handle.exe not installed' }
    }
    Write-Host "${victim}: sweep $sweepOutput $sweepErrors"
    if ($sweepProcess.ExitCode -ne 0 -or $sweepErrors -notmatch 'stoop: recorded') { throw "Sweep failed after $victim" }
    if ([IO.File]::ReadAllText((Join-Path $checkout 'source.txt')) -ne 'unchanged') { throw "Checkout changed after $victim" }
    if (Test-Path -LiteralPath $marker) { throw "Marker survived $victim" }
    $drivesAfter = @([IO.Directory]::GetLogicalDrives())
    if ($probe -and $drivesAfter -contains $mappedDrive) {
        Write-Host "PROBE_SURVIVING_DRIVE_SNAPSHOT utc=$([DateTime]::UtcNow.ToString('o')) victim=$victim drive=$mappedDrive"
        Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CreationDate,Name,CommandLine |
            Format-List | Out-String -Width 4096 | Write-Host
        if ($env:STOOP_TERMINATION_HANDLE -and (Test-Path -LiteralPath $env:STOOP_TERMINATION_HANDLE)) {
            & $env:STOOP_TERMINATION_HANDLE -accepteula -a -nobanner $markerLines[1] 2>&1 | Out-String -Width 4096 | Write-Host
        } else { Write-Host 'PROBE_DRIVE_HANDLES unavailable: handle.exe not installed' }
    }
    if ($drivesAfter -contains $mappedDrive) { throw "Drive survived ${victim}: $mappedDrive; drives: $drivesAfter" }
    $network = @(net.exe use)
    Write-Host "${victim}: network mappings after sweep: $($network -join ' | ')"
    $mapping = @($network | Where-Object { $_ -match '\\\\127\.0\.0\.1\\ovnfs(?:\s|$)' })
    if ($mapping.Count) { throw "Mapping survived ${victim}: $mapping" }
    Write-Host "TERMINATION_OK $victim"
    $probeFailed = $false
    } finally {
        if ($probe) { Finish-TerminationProbe $probe $victim $probeFailed }
    }
}
if (-not $env:STOOP_TERMINATION_PROBE) { Remove-Item -LiteralPath $base -Recurse -Force }
