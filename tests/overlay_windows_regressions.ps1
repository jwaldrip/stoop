$ErrorActionPreference = 'Stop'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$base = Join-Path $env:RUNNER_TEMP ('stoop-short-rename-' + [guid]::NewGuid().ToString('N'))
$root = Join-Path $base 'checkout'
$store = Join-Path $base 'store'
New-Item -ItemType Directory -Path $root -Force | Out-Null
$script = @'
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory x, y | Out-Null
[IO.File]::WriteAllText('x\child.txt', 'source')
[IO.File]::WriteAllText('y\child.txt', 'target')
if ([IO.File]::ReadAllText('x\child.txt') -ne 'source') { throw 'source read failed' }
Move-Item -LiteralPath y -Destination yold
Move-Item -LiteralPath x -Destination y
if ([IO.File]::ReadAllText('y\child.txt') -ne 'source') { throw 'renamed directory lost its child' }
if ([IO.File]::ReadAllText('yold\child.txt') -ne 'target') { throw 'prior directory lost its child' }
[IO.File]::WriteAllText('b', 'file')
Move-Item -LiteralPath b -Destination a
if ([IO.File]::ReadAllText('a') -ne 'file') { throw 'renamed file lost its contents' }
Write-Output 'SINGLE_CHARACTER_RENAME_OK'
'@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $binary
$start.WorkingDirectory = $root
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
foreach ($arg in @('run', '--root', $root, '--store', $store, '--key', 'short-rename',
        '--observer', 'overlay', '--', (Join-Path $PSHOME 'pwsh.exe'),
        '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) {
    $start.ArgumentList.Add($arg)
}
$start.Environment['STOOP_SHIMS'] = 'off'
$start.Environment['STOOP_REPORT'] = 'off'
$process = [Diagnostics.Process]::Start($start)
$stdout = $process.StandardOutput.ReadToEndAsync()
$stderr = $process.StandardError.ReadToEndAsync()
if (-not $process.WaitForExit(90000)) {
    $process.Kill($true)
    throw 'single-character rename timed out'
}
$output = $stdout.GetAwaiter().GetResult()
$errors = $stderr.GetAwaiter().GetResult()
Write-Host $output
Write-Host $errors
if ($process.ExitCode -ne 0 -or $output -notmatch 'SINGLE_CHARACTER_RENAME_OK' -or
    $errors -notmatch 'stoop: recorded') {
    throw 'SINGLE_CHARACTER_RENAME_FAILED'
}
Write-Host 'PASS single-character directory and file renames through the overlay'
