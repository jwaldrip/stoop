$ErrorActionPreference = 'Stop'
$base = Join-Path $env:RUNNER_TEMP ("stoop-old-windows-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
$store = Join-Path $base 'store'
New-Item -ItemType Directory -Path $checkout -Force | Out-Null
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'

function Invoke-Observer([string] $mode, [int] $exitCode) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = $checkout
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $arguments = @('run')
    if ($mode -ne 'default') { $arguments += @('--observer', $mode) }
    $arguments += @('--root', $checkout, '--store', $store, '--key', 'unsupported-build',
        '--', (Join-Path $env:SystemRoot 'System32\cmd.exe'), '/d', '/c',
        "echo COMMAND_RAN & exit /b $exitCode")
    foreach ($arg in $arguments) { $start.ArgumentList.Add($arg) }
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_REPORT'] = 'off'
    $start.Environment.Remove('STOOP_OBSERVER') | Out-Null
    $process = [Diagnostics.Process]::Start($start)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    [pscustomobject]@{
        Code = $process.ExitCode
        Out = $stdout.GetAwaiter().GetResult()
        ErrorText = $stderr.GetAwaiter().GetResult()
    }
}

foreach ($mode in @('default', 'auto', 'overlay')) {
    foreach ($exitCode in @(0, 7)) {
        $result = Invoke-Observer $mode $exitCode
        Write-Host $result.ErrorText
        Write-Host $result.Out
        if ($result.Code -ne $exitCode -or $result.Out -notmatch 'COMMAND_RAN') {
            throw "$mode did not run the command with exit ${exitCode}: exit $($result.Code)"
        }
        if ($result.ErrorText -notmatch 'not traced \(overlay could not start: unsupported Windows build \d+; the overlay needs build 26100 or later\); running without a proof') {
            throw "$mode did not explain the unsupported Windows build"
        }
    }
}
if (Test-Path -LiteralPath (Join-Path $store 'proofs')) { throw 'Unsupported build created proofs' }
if (Test-Path -LiteralPath (Join-Path $base '.checkout.stoop-overlay-marker')) { throw 'Unsupported build created an overlay marker' }
Remove-Item -LiteralPath $base -Recurse -Force
