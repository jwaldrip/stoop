$ErrorActionPreference = 'Stop'

$base = Join-Path $env:RUNNER_TEMP ("stoop-share-root-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
$store = Join-Path $base 'store'
$stoop = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$node = (Get-Command node.exe -ErrorAction Stop).Source
$python = (Get-Command python.exe -ErrorAction Stop).Source
$unsupported = [Environment]::OSVersion.Version.Build -lt 26100

$shareProbe = @'
import ctypes
import os
import sys
from ctypes import wintypes

kernel = ctypes.WinDLL('kernel32', use_last_error=True)
create = kernel.CreateFileW
create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
create.restype = wintypes.HANDLE
close = kernel.CloseHandle
close.argtypes = (wintypes.HANDLE,)
close.restype = wintypes.BOOL
invalid = ctypes.c_void_p(-1).value
path = os.path.join(os.getcwd(), sys.argv[1])

def open_handle(access, share):
    handle = create(path, access, share, None, 3, 0x02000000, None)
    if handle == invalid:
        return None, ctypes.get_last_error()
    return handle, 0

first, first_error = open_handle(0x80000000, 0)
if first is None:
    print(f'SHARE {sys.argv[1]} first_error={first_error} second_read=NOT_RUN attributes=NOT_RUN', flush=True)
    sys.exit(1)
try:
    second, second_error = open_handle(0x80000000, 0)
    if second is not None:
        close(second)
    attributes, attribute_error = open_handle(0x80, 0)
    if attributes is not None:
        close(attributes)
    print(f'SHARE {sys.argv[1]} first=OPEN second_read_error={second_error} attribute_error={attribute_error}', flush=True)
    if second_error != 32 or attribute_error != 0:
        sys.exit(1)
finally:
    close(first)
'@

$nodeWorkload = @'
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const root = fs.realpathSync.native(process.cwd());
assert.equal(fs.readFileSync(path.join(root, "first.txt"), "utf8"), "first source");
console.log("NODE_JEST_REALPATH_OK");
'@
$pytestWorkload = @'
from pathlib import Path

def test_read_from_checkout():
    assert Path("first.txt").read_text() == "first source"
'@

function Invoke-Case($case, [bool] $overlay) {
    $mode = if ($overlay) { 'overlay' } else { 'local' }
    $name = "$mode-$($case.Name)"
    Write-Host "CASE START $name"
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.WorkingDirectory = $checkout
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.Environment['PYTHONDONTWRITEBYTECODE'] = '1'
    $start.Environment['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
    if ($overlay) {
        $start.FileName = $stoop
        foreach ($arg in @('run', '--observer', 'overlay', '--root', $checkout,
                '--store', $store, '--key', $name, '--allow-network', '--', $case.Exe)) {
            $start.ArgumentList.Add($arg)
        }
        $start.Environment['STOOP_SHIMS'] = 'off'
        $start.Environment['STOOP_REPORT'] = 'off'
        $start.Environment['STOOP_FULL'] = '1'
        $start.Environment['STOOP_DEBUG'] = '1'
        $start.Environment['STOOP_SMB_TRACE'] = '1'
    } else {
        $start.FileName = $case.Exe
    }
    foreach ($arg in $case.Args) { $start.ArgumentList.Add($arg) }
    try {
        $process = [Diagnostics.Process]::Start($start)
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit(90000)
        if ($timedOut) {
            $process.Kill($true)
            $process.WaitForExit()
        }
        $output = $stdout.GetAwaiter().GetResult()
        $errors = $stderr.GetAwaiter().GetResult()
        $code = if ($timedOut) { -1 } else { $process.ExitCode }
        if ($timedOut) { $errors += "`nCase timed out" }
    } catch {
        $code = -1
        $output = ''
        $errors = $_.ToString()
    }
    if ($output) { Write-Host $output }
    if ($errors) { Write-Host $errors }
    $passed = $code -eq 0 -and -not [string]::IsNullOrWhiteSpace($output)
    if ($case.Expected -and $output -notmatch $case.Expected) {
        Write-Host "CASE ERROR $name missing output: $($case.Expected)"
        $passed = $false
    }
    if ($overlay -and $case.RequireRecord -and $errors -notmatch 'stoop: recorded') {
        Write-Host "CASE ERROR $name missing stoop: recorded"
        $passed = $false
    }
    $isUnsupported = $overlay -and $unsupported -and $errors -match 'unsupported Windows build .*overlay requires build 26100 or later'
    $verdict = if ($passed) { 'PASS' } else { 'FAIL' }
    $detail = if ($isUnsupported) { ' (unsupported Windows build)' } elseif ($overlay -and $case.RequireRecord -and $passed) { ' recorded=1' } else { '' }
    Write-Host "CASE $verdict $name exit=$code$detail"
    return [pscustomobject]@{ Name = $name; Passed = $passed; Unsupported = $isUnsupported; Output = $output; ErrorText = $errors }
}

try {
    New-Item -ItemType Directory -Path (Join-Path $checkout 'nested') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $checkout 'shared-dir') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $checkout 'first.txt'), 'first source')
    [IO.File]::WriteAllText((Join-Path $checkout 'shared.txt'), 'sharing probe')
    [IO.File]::WriteAllText((Join-Path $checkout '.stoopignore'), ".git`n__pycache__`n.pytest_cache`n")
    [IO.File]::WriteAllText((Join-Path $checkout 'jest-realpath-probe.cjs'), $nodeWorkload)
    [IO.File]::WriteAllText((Join-Path $checkout 'test_share_root.py'), $pytestWorkload)
    & git -C $checkout init --quiet
    if ($LASTEXITCODE -ne 0) { throw "git init failed: $LASTEXITCODE" }
    $checkout = (Resolve-Path -LiteralPath $checkout).Path
    $cases = @(
        [pscustomobject]@{ Name = 'node-root'; Exe = $node; Args = @('-e', 'console.log(require("fs").realpathSync.native(process.cwd()))') },
        [pscustomobject]@{ Name = 'node-subdirectory'; Exe = $node; Args = @('-e', 'console.log(require("fs").realpathSync.native(require("path").join(process.cwd(), "nested")))') },
        [pscustomobject]@{ Name = 'node-file'; Exe = $node; Args = @('-e', 'console.log(require("fs").realpathSync.native(require("path").join(process.cwd(), "first.txt")))') },
        [pscustomobject]@{ Name = 'python-root-list'; Exe = $python; Args = @('-c', 'import os; print(os.path.realpath(os.getcwd())); print(len(os.listdir(".")))') },
        [pscustomobject]@{ Name = 'share-file'; Exe = $python; Args = @('-c', $shareProbe, 'shared.txt') },
        [pscustomobject]@{ Name = 'share-directory'; Exe = $python; Args = @('-c', $shareProbe, 'shared-dir') },
        [pscustomobject]@{ Name = 'node-jest-realpath-1'; Exe = $node; Args = @('jest-realpath-probe.cjs'); Expected = 'NODE_JEST_REALPATH_OK'; RequireRecord = $true },
        [pscustomobject]@{ Name = 'node-jest-realpath-2'; Exe = $node; Args = @('jest-realpath-probe.cjs'); Expected = 'NODE_JEST_REALPATH_OK' },
        [pscustomobject]@{ Name = 'pytest-1'; Exe = $python; Args = @('-B', '-m', 'pytest', '-q', '-s', '-p', 'no:cacheprovider', 'test_share_root.py'); Expected = '1 passed'; RequireRecord = $true },
        [pscustomobject]@{ Name = 'pytest-2'; Exe = $python; Args = @('-B', '-m', 'pytest', '-q', '-s', '-p', 'no:cacheprovider', 'test_share_root.py'); Expected = '1 passed' }
    )
    $results = @{}
    foreach ($case in $cases) {
        foreach ($overlay in @($false, $true)) {
            $result = Invoke-Case $case $overlay
            $results[$result.Name] = $result
        }
    }
    foreach ($name in @('share-file', 'share-directory')) {
        $local = ($results["local-$name"].Output -split "`r?`n" | Where-Object { $_ -like 'SHARE *' }) -join '; '
        $remote = ($results["overlay-$name"].Output -split "`r?`n" | Where-Object { $_ -like 'SHARE *' }) -join '; '
        if (-not $local) { $local = $results["local-$name"].ErrorText }
        if (-not $remote) { $remote = $results["overlay-$name"].ErrorText }
        Write-Host "SHARE COMPARISON $name LOCAL=[$local] OVERLAY=[$remote]"
    }
    $failed = @($results.Values | Where-Object { -not $_.Passed -and -not $_.Unsupported })
    $unsupportedCases = @($results.Values | Where-Object { $_.Unsupported })
    if ($unsupportedCases.Count) { Write-Host "Overlay unsupported on Windows build $([Environment]::OSVersion.Version.Build): $($unsupportedCases.Name -join ', ')" }
    if ($failed.Count) { throw "Failed cases: $($failed.Name -join ', ')" }
} finally {
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
}
