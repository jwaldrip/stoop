$ErrorActionPreference = 'Stop'

$base = Join-Path $env:RUNNER_TEMP ("stoop-overlay-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
$store = Join-Path $base 'store'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
New-Item -ItemType Directory -Path (Join-Path $checkout 'nested') -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $checkout 'first.txt'), 'first source')
[IO.File]::WriteAllText((Join-Path $checkout 'nested\second.txt'), 'second source')
$checkout = (Resolve-Path -LiteralPath $checkout).Path
$netBefore = @(net.exe use)
if ($LASTEXITCODE -ne 0) { throw 'net use failed before launch' }

$script = @'
$ErrorActionPreference = 'Stop'
$resolved = (Resolve-Path -LiteralPath .).Path
if (-not [string]::Equals((Get-Location).Path, $resolved, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Working directory and resolved path differ: $((Get-Location).Path), $resolved"
}
$driveRoot = [IO.Path]::GetPathRoot($resolved)
if (-not $driveRoot -or $resolved.Substring($driveRoot.Length).TrimEnd('\') -ne 'nested') {
    throw "Working directory is not nested under the mapped drive: $resolved"
}
if (-not (Test-Path -LiteralPath $env:STOOP_ACCEPTANCE_ROOT -PathType Container)) {
    throw 'Original checkout disappeared during the command'
}

$uses = @(net.exe use)
if ($LASTEXITCODE -ne 0) { throw 'net use failed inside the view' }
$remotePattern = '\\\\((?:127\.0\.0\.1|(?:0{1,4}-){7}0{0,3}1\.ipv6-literal\.net))\\ovnfs(?:\s|$)'
$mapping = @($uses | Where-Object {
    $_ -match [regex]::Escape($driveRoot.Substring(0, 2)) -and $_ -match $remotePattern
})
if ($mapping.Count -ne 1) { throw "Expected one mapped checkout share, got: $($uses -join ' | ')" }
$mapping[0] -match $remotePattern | Out-Null
$server = $Matches[1]
$address = if ($server -eq '127.0.0.1') { '127.0.0.1' } else { '::1' }
$launcher = (Get-CimInstance Win32_Process -Filter "ProcessId = $PID").ParentProcessId
$listeners = @(Get-NetTCPConnection -OwningProcess $launcher -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -eq $address })
if ($listeners.Count -ne 1 -or $listeners[0].LocalPort -eq 445) {
    throw "Wrong per-run SMB endpoint for $server, launcher ${launcher}: $listeners"
}
Write-Output "Observed SMB server $server on $($listeners[0].LocalAddress):$($listeners[0].LocalPort)"

if ([IO.File]::ReadAllText('..\first.txt') -ne 'first source') { throw 'First source mismatch' }
if ([IO.File]::ReadAllText('second.txt') -ne 'second source') { throw 'Second source mismatch' }
[IO.File]::WriteAllText('created.txt', 'created in the view')
Move-Item -LiteralPath 'created.txt' -Destination 'renamed.txt'
if ([IO.File]::ReadAllText('renamed.txt') -ne 'created in the view') { throw 'Rename content mismatch' }
Remove-Item -LiteralPath 'renamed.txt'
if (Test-Path -LiteralPath 'created.txt') { throw 'Created name survived rename' }
if (Test-Path -LiteralPath 'renamed.txt') { throw 'Renamed file survived deletion' }
$walk = @(Get-ChildItem -LiteralPath .. -File -Recurse | ForEach-Object { $_.Name })
if ($walk -notcontains 'first.txt' -or $walk -notcontains 'second.txt') { throw "Tree walk missed source files: $walk" }
Write-Output 'WINDOWS_OVERLAY_ACCEPTANCE_OK'
'@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $binary
$start.WorkingDirectory = Join-Path $checkout 'nested'
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
foreach ($arg in @('run', '--observer', 'overlay', '--root', $checkout, '--store', $store,
        '--key', 'windows-acceptance', '--allow-network', '--', (Join-Path $PSHOME 'pwsh.exe'),
        '-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)) {
    $start.ArgumentList.Add($arg)
}
$start.Environment['STOOP_ACCEPTANCE_ROOT'] = $checkout
$start.Environment['STOOP_ACCEPTANCE_LEGACY'] = if ($env:RUNNER_LABEL -eq 'windows-2022') { '1' } else { '0' }
$start.Environment['STOOP_SHIMS'] = 'off'
$start.Environment['STOOP_DEBUG'] = '1'
$start.Environment['STOOP_SMB_TRACE'] = '1'
$start.Environment['STOOP_REPORT'] = 'off'
$start.Environment['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
$start.Environment.Remove('RUNNER_TOOL_CACHE') | Out-Null
$process = [Diagnostics.Process]::Start($start)
$stdout = $process.StandardOutput.ReadToEndAsync()
$stderr = $process.StandardError.ReadToEndAsync()
$timedOut = -not $process.WaitForExit(90000)
if ($timedOut) {
    $process.Kill()
    $process.WaitForExit()
}
$output = $stdout.GetAwaiter().GetResult()
$errors = $stderr.GetAwaiter().GetResult()
Write-Host $output
Write-Host $errors
if ($timedOut) { throw 'stoop launcher timed out' }
if ($process.ExitCode -ne 0) { throw "stoop exited $($process.ExitCode)" }
if ($output -notmatch 'WINDOWS_OVERLAY_ACCEPTANCE_OK') { throw 'Command did not complete in the view' }
if ($errors -notmatch 'stoop: recorded') { throw 'stoop did not record a proof' }

$proofPath = Join-Path $store 'proofs\windows-acceptance.json'
$proof = (Get-Content -LiteralPath $proofPath -Raw | ConvertFrom-Json).proofs[0]
if ($proof.provenance.tracer -ne 'overlay-smb') { throw "Wrong observer: $($proof.provenance.tracer)" }
$inputs = @($proof.inputs | ForEach-Object { $_.path -replace '\\', '/' })
foreach ($expected in @('first.txt', 'nested/second.txt')) {
    if ($inputs -notcontains $expected) { throw "Missing input $expected; got: $inputs" }
    $recordedInput = @($proof.inputs | Where-Object { ($_.path -replace '\\', '/') -eq $expected })
    if ($recordedInput.Count -ne 1 -or $recordedInput[0].id -notmatch '^f:[0-9a-f]{64}$') {
        throw "Input $expected has no content fingerprint: $($recordedInput | ConvertTo-Json -Compress)"
    }
}

if (-not (Test-Path -LiteralPath $checkout -PathType Container)) { throw 'Checkout was not restored' }
$item = Get-Item -LiteralPath $checkout -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Checkout still has a reparse point' }
if ([IO.File]::ReadAllText((Join-Path $checkout 'first.txt')) -ne 'first source') { throw 'First source changed' }
if ([IO.File]::ReadAllText((Join-Path $checkout 'nested\second.txt')) -ne 'second source') { throw 'Second source changed' }
if ((Test-Path -LiteralPath (Join-Path $checkout 'nested\created.txt')) -or
    (Test-Path -LiteralPath (Join-Path $checkout 'nested\renamed.txt'))) { throw 'Temporary file survived cleanup' }
foreach ($suffix in @('.stoop-overlay-marker', '.stoop-overlay-backup')) {
    if (Test-Path -LiteralPath (Join-Path $base ('.checkout' + $suffix))) { throw "Recovery artifact survived: $suffix" }
}
$netAfter = @(net.exe use)
if ($LASTEXITCODE -ne 0) { throw 'net use failed after launch' }
$remaining = @($netAfter | Where-Object { $_ -match '\\\\(?:127\.0\.0\.1|(?:0{1,4}-){7}0{0,3}1\.ipv6-literal\.net)\\ovnfs(?:\s|$)' })
if ($remaining.Count -ne 0) { throw "Overlay drive mapping survived: $remaining" }
Write-Host "Original checkout intact: $checkout"
Write-Host "Recorded source inputs: $($inputs -join ', ')"
Write-Host "Network mappings before: $($netBefore -join ' | ')"
Write-Host "Network mappings after: $($netAfter -join ' | ')"
Remove-Item -LiteralPath $base -Recurse -Force
