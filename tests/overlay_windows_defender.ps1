$ErrorActionPreference = 'Stop'
$base = Join-Path $env:RUNNER_TEMP ("stoop-defender-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
New-Item -ItemType Directory -Path $checkout -Force | Out-Null
foreach ($index in 1..2000) {
    [IO.File]::WriteAllText((Join-Path $checkout ("file-{0:D4}.txt" -f $index)), "fixture $index")
}
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$command = '$watch = [Diagnostics.Stopwatch]::StartNew(); $count = 0; foreach ($file in [IO.Directory]::EnumerateFiles((Get-Location).Path)) { [IO.File]::ReadAllText($file) | Out-Null; $count++ }; $watch.Stop(); if ($count -ne 2000) { throw "Expected 2000 files, saw $count" }; Write-Output "WALK_MS=$($watch.ElapsedMilliseconds)"'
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
    $milliseconds = [int]$Matches[1]
    if ($overlay -and $errors -notmatch 'stoop: recorded') { throw "$key walk did not record" }
    $milliseconds
}
$status = Get-MpComputerStatus -ErrorAction Stop
if (-not $status.RealTimeProtectionEnabled) { throw 'Defender real-time protection is not enabled' }
$preference = Get-MpPreference
if (@($preference.ExclusionProcess) -contains $binary) { throw 'stoop was already excluded from Defender' }
$local = Measure-Walk $false 'local'
$normal = Measure-Walk $true 'overlay-default'
try {
    Add-MpPreference -ExclusionProcess $binary -ErrorAction Stop
    if (@((Get-MpPreference).ExclusionProcess) -notcontains $binary) { throw 'Defender exclusion did not apply' }
    $excluded = Measure-Walk $true 'overlay-excluded'
} finally {
    Remove-MpPreference -ExclusionProcess $binary -ErrorAction Stop
}
if (@((Get-MpPreference).ExclusionProcess) -contains $binary) { throw 'Defender exclusion survived cleanup' }
Write-Host "DEFENDER_WALK_MS local=$local overlay_default=$normal overlay_excluded=$excluded files=2000"
Remove-Item -LiteralPath $base -Recurse -Force
