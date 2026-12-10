param(
    [Parameter(Mandatory)]
    [ValidateSet('held-file', 'held-cwd', 'simultaneous')]
    [string] $Case,
    [ValidateRange(1, 100)]
    [int] $Rounds = 1,
    [ValidateSet('idle', 'read', 'open', 'delayed-release')]
    [string] $HolderState = 'read'
)

$ErrorActionPreference = 'Stop'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$base = Join-Path $env:RUNNER_TEMP ("stoop-isolation-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -Force | Out-Null

function Wait-Until([scriptblock] $condition, [string] $description) {
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (& $condition) { return }
        Start-Sleep -Milliseconds 50
    }
    throw "Timed out waiting for $description"
}

function Start-Run([string] $checkout, [string] $store, [string] $key, [string] $signal, [string] $release) {
    $command = @'
$ErrorActionPreference = 'Stop'
$cwd = (Get-Location).Path
if ($cwd -notmatch '^[A-Z]:\\') { throw "Not in a mapped drive: $cwd" }
$content = [IO.File]::ReadAllText('source.txt')
Write-Output "MAPPED_CWD=$cwd CONTENT=$content"
[IO.File]::WriteAllText($env:STOOP_ISOLATION_SIGNAL, [IO.Path]::GetFullPath('source.txt'))
$deadline = [DateTime]::UtcNow.AddSeconds(30)
while (-not (Test-Path -LiteralPath $env:STOOP_ISOLATION_RELEASE) -and [DateTime]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 25
}
if (-not (Test-Path -LiteralPath $env:STOOP_ISOLATION_RELEASE)) { throw 'Release was not signaled' }
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = $checkout
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in @('run', '--observer', 'overlay', '--root', $checkout, '--store', $store,
            '--key', $key, '--allow-network', '--', (Join-Path $PSHOME 'pwsh.exe'),
            '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) {
        $start.ArgumentList.Add($arg)
    }
    $start.Environment['STOOP_ISOLATION_SIGNAL'] = $signal
    $start.Environment['STOOP_ISOLATION_RELEASE'] = $release
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_DEBUG'] = '1'
    $start.Environment['STOOP_REPORT'] = 'off'
    $start.Environment['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    $start.Environment.Remove('RUNNER_TOOL_CACHE') | Out-Null
    $process = [Diagnostics.Process]::Start($start)
    return @{ Process = $process; Out = $process.StandardOutput.ReadToEndAsync(); Err = $process.StandardError.ReadToEndAsync() }
}

function Finish-Run($run, [string] $label, [string] $expected = 'recorded') {
    if (-not $run.Process.WaitForExit(30000)) {
        $run.Process.Kill()
        throw "$label timed out"
    }
    $out = $run.Out.GetAwaiter().GetResult()
    $err = $run.Err.GetAwaiter().GetResult()
    Write-Host "$label stdout: $out"
    Write-Host "$label stderr: $err"
    if ($run.Process.ExitCode -ne 0 -or $out -notmatch 'MAPPED_CWD=[A-Z]:\\') {
        throw "$label did not run from its mapped drive"
    }
    if ($expected -eq 'measured') {
        $statuses = [regex]::Matches($err, 'WNetCancelConnection clean [A-Z]: status=(\d+)')
        if ($statuses.Count -eq 0) { throw "$label did not report its unforced disconnect status" }
        $first = [int]$statuses[0].Groups[1].Value
        $last = [int]$statuses[$statuses.Count - 1].Groups[1].Value
        Write-Host "UNFORCED_RESULT label=$label state=$HolderState status=$first final=$last"
        $expected = if ($last -eq 0) { 'recorded' } elseif ($last -in @(2401, 2404)) { 'busy' } else { 'unknown' }
    }
    if ($expected -eq 'busy') {
        if ($err -notmatch 'stoop: not recorded: the checkout is still in use after the command ended' -or
            $err -notmatch 'stoop: still-open paths:' -or $err -match 'stoop: recorded') {
            throw "$label did not refuse the busy checkout"
        }
    } elseif ($expected -eq 'unknown') {
        if ($err -notmatch 'stoop: not recorded: cannot determine whether the drive is still in use:' -or $err -match 'stoop: recorded') {
            throw "$label did not refuse the unknown disconnect status"
        }
    } elseif ($err -notmatch 'stoop: recorded') {
        throw "$label did not record"
    }
}

try {
    for ($round = 1; $round -le $Rounds; $round++) {
        $caseRoot = Join-Path $base "round-$round"
        $firstRoot = Join-Path $caseRoot 'first'
        $secondRoot = Join-Path $caseRoot 'second'
        $store = Join-Path $caseRoot 'store'
        New-Item -ItemType Directory -Path $firstRoot, $secondRoot -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $firstRoot 'source.txt'), 'first')
        [IO.File]::WriteAllText((Join-Path $secondRoot 'source.txt'), 'second')
        $firstSignal = Join-Path $caseRoot 'first-signal'
        $firstRelease = Join-Path $caseRoot 'first-release'
        $secondSignal = Join-Path $caseRoot 'second-signal'
        $secondRelease = Join-Path $caseRoot 'second-release'
        $holderSignal = Join-Path $caseRoot 'holder-signal'
        $holderRelease = Join-Path $caseRoot 'holder-release'
        $holderResult = Join-Path $caseRoot 'holder-result'
        $holderStop = Join-Path $caseRoot 'holder-stop'
        $first = Start-Run $firstRoot $store "first-$round" $firstSignal $firstRelease
        $second = $null
        $holder = $null
        try {
            Wait-Until { (Test-Path -LiteralPath $firstSignal) -or $first.Process.HasExited } 'first mapped command'
            if ($first.Process.HasExited) { Finish-Run $first 'first'; throw 'First command exited before its signal' }
            $firstMapped = [IO.File]::ReadAllText($firstSignal)
            if ($Case -eq 'held-file') {
                $holder = [IO.File]::Open($firstMapped, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
            } elseif ($Case -eq 'held-cwd') {
                $holderCommand = @'
[IO.File]::WriteAllText($env:STOOP_HOLDER_SIGNAL, $PID)
$deadline = [DateTime]::UtcNow.AddSeconds(30)
while (-not (Test-Path -LiteralPath $env:STOOP_HOLDER_RELEASE) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 25 }
if ($env:STOOP_HOLDER_STATE -eq 'delayed-release') {
    Start-Sleep -Seconds 1
    [IO.File]::WriteAllText($env:STOOP_HOLDER_RESULT, 'released')
    exit 0
}
$held = $null
try {
    if ($env:STOOP_HOLDER_STATE -eq 'open') {
        $held = [IO.File]::Open('source.txt', [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
        $result = 'open'
    } elseif ($env:STOOP_HOLDER_STATE -eq 'read') {
        $result = 'read=' + [IO.File]::ReadAllText('source.txt')
    } else {
        $result = 'idle'
    }
} catch { $result = 'error=' + $_.Exception.Message }
[IO.File]::WriteAllText($env:STOOP_HOLDER_RESULT, $result)
while (-not (Test-Path -LiteralPath $env:STOOP_HOLDER_STOP) -and [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 25 }
if ($held) { try { $held.Dispose() } catch {} }
'@
                $holderStart = [Diagnostics.ProcessStartInfo]::new()
                $holderStart.FileName = Join-Path $PSHOME 'pwsh.exe'
                $holderStart.WorkingDirectory = Split-Path -Parent $firstMapped
                $holderStart.UseShellExecute = $false
                foreach ($arg in @('-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand',
                        [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($holderCommand)))) {
                    $holderStart.ArgumentList.Add($arg)
                }
                $holderStart.Environment['STOOP_HOLDER_SIGNAL'] = $holderSignal
                $holderStart.Environment['STOOP_HOLDER_RELEASE'] = $holderRelease
                $holderStart.Environment['STOOP_HOLDER_RESULT'] = $holderResult
                $holderStart.Environment['STOOP_HOLDER_STOP'] = $holderStop
                $holderStart.Environment['STOOP_HOLDER_STATE'] = $HolderState
                $holder = [Diagnostics.Process]::Start($holderStart)
                Wait-Until { (Test-Path -LiteralPath $holderSignal) -or $holder.HasExited } 'current-directory holder'
                if ($holder.HasExited) { throw 'Current-directory holder exited early' }
            }
            if ($Case -ne 'simultaneous') {
                if ($Case -eq 'held-cwd' -and $HolderState -eq 'delayed-release') {
                    $holderClock = [Diagnostics.Stopwatch]::StartNew()
                    [IO.File]::WriteAllText($holderRelease, 'release')
                }
                [IO.File]::WriteAllText($firstRelease, 'exit')
                Finish-Run $first 'first' 'busy'
                if ($Case -eq 'held-cwd' -and $HolderState -eq 'delayed-release') {
                    if ($holder.HasExited) { throw 'Holder exited before the busy refusal' }
                    Wait-Until { $holder.HasExited } 'delayed holder exit'
                    $holderClock.Stop()
                    Write-Host "DELAYED_HOLDER_OK round=$round elapsed_ms=$($holderClock.ElapsedMilliseconds)"
                    continue
                }
            }
            $second = Start-Run $secondRoot $store "second-$round" $secondSignal $secondRelease
            Wait-Until { (Test-Path -LiteralPath $secondSignal) -or $second.Process.HasExited } 'second mapped command'
            if ($second.Process.HasExited) { Finish-Run $second 'second'; throw 'Second command exited before its signal' }
            $secondMapped = [IO.File]::ReadAllText($secondSignal)
            Write-Host "ISOLATION_MAPPINGS case=$Case round=$round first=$firstMapped second=$secondMapped"
            if ($Case -eq 'held-file') {
                try { Write-Host "STALE_FILE_READ round=$round value=$($holder.ReadByte())" }
                catch { Write-Host "STALE_FILE_READ round=$round error=$($_.Exception.InnerException.Message)" }
            } elseif ($Case -eq 'held-cwd') {
                [IO.File]::WriteAllText($holderRelease, 'read')
                Wait-Until { (Test-Path -LiteralPath $holderResult) -or $holder.HasExited } 'old current-directory read'
                if (Test-Path -LiteralPath $holderResult) {
                    $observed = [IO.File]::ReadAllText($holderResult)
                    Write-Host "STALE_CWD_READ round=$round result=$observed"
                } else { throw 'Current-directory holder exited without a read result' }
            }
            [IO.File]::WriteAllText($secondRelease, 'exit')
            if ($Case -eq 'held-cwd') {
                if ($holder.HasExited) { throw 'Old current-directory holder exited before second teardown' }
                Finish-Run $second 'second' 'measured'
            } else {
                Finish-Run $second 'second'
            }
            if ($Case -eq 'simultaneous') {
                [IO.File]::WriteAllText($firstRelease, 'exit')
                Finish-Run $first 'first'
            }
            Write-Host "WINDOWS_SMB_ISOLATION_OK case=$Case round=$round"
        } finally {
            foreach ($file in @($firstRelease, $secondRelease, $holderRelease, $holderStop)) {
                if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, 'cleanup') }
            }
            if ($holder -is [Diagnostics.Process]) {
                if (-not $holder.HasExited) { $holder.Kill(); $null = $holder.WaitForExit(5000) }
                $holder.Dispose()
            } elseif ($holder) { try { $holder.Dispose() } catch { Write-Host "Holder close: $_" } }
            foreach ($run in @($first, $second)) {
                if ($run -and -not $run.Process.HasExited) { $run.Process.Kill(); $null = $run.Process.WaitForExit(5000) }
            }
        }
    }
} finally {
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Continue
}
