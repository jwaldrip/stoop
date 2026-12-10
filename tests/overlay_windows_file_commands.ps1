$ErrorActionPreference = 'Stop'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$base = Join-Path $env:RUNNER_TEMP ('stoop-file-command-' + [guid]::NewGuid().ToString('N'))
$script = @'
[IO.File]::WriteAllText('result.txt', 'result')
Write-Output 'FILE_COMMAND_EXECUTED'
'@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
$commandNames = @('GITHUB_OUTPUT', 'GITHUB_ENV', 'GITHUB_PATH', 'GITHUB_STATE', 'GITHUB_STEP_SUMMARY')
New-Item -ItemType Directory -Path $base -Force | Out-Null

function Run-Observed([string] $Root, [string] $Store, [hashtable] $Destinations, [bool] $Restore) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = $Root
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $arguments = @('run', '--root', $Root, '--store', $Store, '--key', 'file-command',
        '--observer', 'overlay')
    if ($Restore) { $arguments += @('--restore', 'result.txt') }
    $arguments += @('--', (Join-Path $PSHOME 'pwsh.exe'), '-NoProfile',
        '-NonInteractive', '-EncodedCommand', $encoded)
    foreach ($arg in $arguments) {
        $start.ArgumentList.Add($arg)
    }
    foreach ($name in $commandNames) { $start.Environment[$name] = $Destinations[$name] }
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_REPORT'] = 'off'
    $process = [Diagnostics.Process]::Start($start)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(90000)) {
        $process.Kill($true)
        throw 'file-command observation timed out'
    }
    $output = $stdout.GetAwaiter().GetResult()
    $errors = $stderr.GetAwaiter().GetResult()
    Write-Host $output
    Write-Host $errors
    return @{ Exit = $process.ExitCode; Output = $output; Errors = $errors }
}

$failures = [Collections.Generic.List[string]]::new()
foreach ($case in @('ordinary', 'fresh', 'hardlink', 'case', 'junction', 'missing', 'unreadable')) {
    try {
        $caseBase = Join-Path $base $case
        $root = Join-Path $caseBase 'checkout'
        $store = Join-Path $caseBase 'store'
        $commands = Join-Path $caseBase 'commands'
        New-Item -ItemType Directory -Path $root, $commands -Force | Out-Null
        $destinations = @{}
        foreach ($name in $commandNames) {
            $path = Join-Path $commands $name
            [IO.File]::WriteAllText($path, '')
            $destinations[$name] = $path
        }
        Write-Host "FILE_COMMAND_CASE $case first"
        $first = Run-Observed $root $store $destinations ($case -eq 'fresh')
        if ($first.Exit -ne 0 -or $first.Output -notmatch 'FILE_COMMAND_EXECUTED' -or
            $first.Errors -notmatch 'stoop: recorded') { throw 'first run did not record' }
        $target = Join-Path $root 'result.txt'
        switch ($case) {
            'fresh' { Remove-Item -LiteralPath $target }
            'hardlink' {
                $alias = Join-Path $caseBase 'hardlink.txt'
                New-Item -ItemType HardLink -Path $alias -Target $target | Out-Null
                $destinations['GITHUB_OUTPUT'] = $alias
            }
            'case' { $destinations['GITHUB_OUTPUT'] = Join-Path $root 'RESULT.TXT' }
            'junction' {
                $alias = Join-Path $caseBase 'junction'
                New-Item -ItemType Junction -Path $alias -Target $root | Out-Null
                $destinations['GITHUB_OUTPUT'] = Join-Path $alias 'result.txt'
            }
            'missing' { $destinations['GITHUB_OUTPUT'] = Join-Path $caseBase 'missing.txt' }
            'unreadable' {
                $denied = Join-Path $caseBase 'denied'
                New-Item -ItemType Directory -Path $denied | Out-Null
                $destinations['GITHUB_OUTPUT'] = Join-Path $denied 'command.txt'
                [IO.File]::WriteAllText($destinations['GITHUB_OUTPUT'], '')
                $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                & icacls.exe $denied /deny (('*{0}:(OI)(CI)(RX)' -f $sid)) | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'could not deny directory access' }
                try {
                    Get-ChildItem -LiteralPath $denied -Force -ErrorAction Stop | Out-Null
                    throw 'directory remained readable after deny ACL'
                } catch [UnauthorizedAccessException] { }
            }
        }
        Write-Host "FILE_COMMAND_CASE $case second"
        $second = Run-Observed $root $store $destinations ($case -eq 'fresh')
        if ($second.Exit -ne 0) { throw 'second run failed' }
        if ($case -in @('ordinary', 'fresh')) {
            if ($second.Errors -notmatch 'stoop: skip' -or $second.Output -match 'FILE_COMMAND_EXECUTED') {
                throw "$case output was not skipped"
            }
            if ($case -eq 'fresh' -and [IO.File]::ReadAllText($target) -ne 'result') {
                throw 'fresh output was not restored'
            }
        } elseif ($second.Errors -match 'stoop: skip' -or $second.Output -notmatch 'FILE_COMMAND_EXECUTED') {
            throw 'file-command alias or unknown destination was skipped'
        }
        Write-Host "PASS FILE_COMMAND_CASE $case"
    } catch {
        $failures.Add("$case : $_")
        Write-Host "FAIL FILE_COMMAND_CASE $case : $_"
    }
}
if ($failures.Count -gt 0) { throw ($failures -join '; ') }
