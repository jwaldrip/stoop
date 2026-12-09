$ErrorActionPreference = 'Stop'
$base = Join-Path $env:RUNNER_TEMP ("stoop-defender-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
New-Item -ItemType Directory -Path $checkout -Force | Out-Null
foreach ($index in 1..2000) {
    [IO.File]::WriteAllText((Join-Path $checkout ("file-{0:D4}.txt" -f $index)), "fixture $index")
}
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$command = '$watch = [Diagnostics.Stopwatch]::StartNew(); $count = 0; foreach ($file in [IO.Directory]::EnumerateFiles((Get-Location).Path)) { [IO.File]::ReadAllText($file) | Out-Null; $count++ }; $watch.Stop(); if ($count -ne 2000) { throw "Expected 2000 files, saw $count" }; Write-Output "WALK_CWD=$((Get-Location).Path)"; Write-Output "WALK_MS=$($watch.ElapsedMilliseconds)"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
function Measure-Walk([bool] $overlay, [string] $key) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.WorkingDirectory = $checkout
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    if ($overlay) {
        $start.FileName = $binary
        $args = @('run', '--observer', 'overlay', '--root', $checkout, '--store', (Join-Path $base $key), '--key', $key, '--allow-network', '--', (Join-Path $PSHOME 'pwsh.exe'))
    } else {
        $start.FileName = Join-Path $PSHOME 'pwsh.exe'
        $args = @()
    }
    foreach ($arg in ($args + @('-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded))) { $start.ArgumentList.Add($arg) }
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_DEBUG'] = '1'
    $start.Environment['STOOP_REPORT'] = 'off'
    $start.Environment['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    $start.Environment.Remove('RUNNER_TOOL_CACHE') | Out-Null
    $process = [Diagnostics.Process]::Start($start)
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(120000)) { $process.Kill(); throw "$key walk timed out" }
    $output = $out.GetAwaiter().GetResult()
    $errors = $err.GetAwaiter().GetResult()
    Write-Host "${key}: $output $errors"
    if ($process.ExitCode -ne 0 -or $output -notmatch 'WALK_MS=(\d+)') { throw "$key walk failed" }
    if ($output -notmatch '(?m)^WALK_CWD=([A-Z]:\\[^\r\n]*)') { throw "$key walk did not report its working directory" }
    $walkDirectory = $Matches[1]
    if ($overlay -and $walkDirectory -ieq $checkout) { throw 'Overlay walk ran in the original checkout' }
    if (-not $overlay -and $walkDirectory -ine $checkout) { throw "Local walk ran in $walkDirectory" }
    if ($output -notmatch 'WALK_MS=(\d+)') { throw "$key walk did not report its elapsed time" }
    $milliseconds = [int]$Matches[1]
    if ($overlay -and $errors -notmatch 'stoop: recorded') { throw "$key walk did not record" }
    $milliseconds
}
$status = Get-MpComputerStatus -ErrorAction Stop
$local = Measure-Walk $false 'local'
$normal = Measure-Walk $true 'overlay'
Write-Host "WINDOWS_WALK_MS local=$local overlay=$normal files=2000 realtime_protection=$($status.RealTimeProtectionEnabled)"
if (-not $status.RealTimeProtectionEnabled) { Write-Host 'Defender cost was not measurable: real-time protection is off' }
Remove-Item -LiteralPath $base -Recurse -Force
