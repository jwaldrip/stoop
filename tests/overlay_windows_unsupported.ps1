$ErrorActionPreference = 'Stop'
$base = Join-Path $env:RUNNER_TEMP ("stoop-old-windows-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
$store = Join-Path $base 'store'
New-Item -ItemType Directory -Path $checkout -Force | Out-Null
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'

function Invoke-Observer([string] $mode) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = $checkout
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in @('run', '--observer', $mode, '--root', $checkout, '--store', $store,
            '--key', 'unsupported-build', '--', (Join-Path $env:SystemRoot 'System32\cmd.exe'),
            '/C', 'echo', 'COMMAND_RAN')) {
        $start.ArgumentList.Add($arg)
    }
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_REPORT'] = 'off'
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

$explicit = Invoke-Observer 'overlay'
Write-Host $explicit.ErrorText
if ($explicit.Code -ne 2 -or $explicit.ErrorText -notmatch 'unsupported Windows build 20348; overlay requires build 26100 or later') {
    throw "Explicit overlay did not refuse build 20348: exit $($explicit.Code)"
}
if ($explicit.Out -match 'COMMAND_RAN') { throw 'Explicit overlay ran the command on an unsupported build' }
$automatic = Invoke-Observer 'auto'
Write-Host $automatic.ErrorText
Write-Host $automatic.Out
if ($automatic.Code -ne 0 -or $automatic.Out -notmatch 'COMMAND_RAN' -or $automatic.ErrorText -notmatch 'no compatible tracer') {
    throw 'Automatic observer did not run without a proof on the unsupported build'
}
if (Test-Path -LiteralPath (Join-Path $base '.checkout.stoop-overlay-marker')) { throw 'Unsupported build created an overlay marker' }
Remove-Item -LiteralPath $base -Recurse -Force
