$ErrorActionPreference = 'Stop'
$base = Join-Path $env:RUNNER_TEMP ("stoop-retry-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
$shimHome = Join-Path $base 'shim-home'
$store = Join-Path $base 'store'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
New-Item -ItemType Directory -Path $checkout, $shimHome -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $checkout 'source.txt'), 'source')
$command = '[IO.File]::ReadAllText("source.txt") | Out-Null; Write-Output ("RETRY_CWD=" + (Get-Location).Path)'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $binary
$start.WorkingDirectory = $checkout
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
foreach ($arg in @('run', '--observer', 'overlay', '--root', $checkout, '--store', $store,
        '--key', 'retry-second-root', '--allow-network', '--', (Join-Path $PSHOME 'pwsh.exe'),
        '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) {
    $start.ArgumentList.Add($arg)
}
$start.Environment['STOOP_SHIMS'] = 'python'
$start.Environment['STOOP_SHIM_HOME'] = $shimHome
$start.Environment['STOOP_TEST_SMB_SECOND_ROOT_CONFLICT'] = '1'
$start.Environment['STOOP_DEBUG'] = '1'
$start.Environment['STOOP_REPORT'] = 'off'
$process = [Diagnostics.Process]::Start($start)
$out = $process.StandardOutput.ReadToEndAsync()
$err = $process.StandardError.ReadToEndAsync()
try {
    if (-not $process.WaitForExit(30000)) { $process.Kill(); throw 'Retry launch timed out' }
    $output = $out.GetAwaiter().GetResult()
    $errors = $err.GetAwaiter().GetResult()
    Write-Host "retry stdout: $output"
    Write-Host "retry stderr: $errors"
    if ($process.ExitCode -ne 0 -or $output -notmatch 'RETRY_CWD=[A-Z]:\\' -or
        $errors -notmatch 'injecting second-root SMB name conflict' -or
        $errors -notmatch 'SMB name attempt 2/4:' -or $errors -notmatch 'stoop: recorded') {
        throw 'Second-root collision did not restore and retry successfully'
    }
    foreach ($root in @('checkout', 'shim-home')) {
        if (Test-Path -LiteralPath (Join-Path $base ".$root.stoop-overlay-marker")) { throw "Recovery marker survived for $root" }
    }
    $mapping = @(net.exe use | Where-Object { $_ -match '\\\\(?:127\.0\.0\.1|(?:0{1,4}-){7}0{0,3}1\.ipv6-literal\.net)\\ovnfs(?:-\d+)?(?:\s|$)' })
    if ($mapping.Count) { throw "SMB mapping survived retry: $mapping" }
    Write-Host 'WINDOWS_SMB_RETRY_OK'
} finally {
    if (-not $process.HasExited) { $process.Kill(); $null = $process.WaitForExit(5000) }
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction Continue
}
