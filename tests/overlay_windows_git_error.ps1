$ErrorActionPreference = 'Stop'
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$base = Join-Path $env:RUNNER_TEMP ('stoop-git-error-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base -Force | Out-Null
$git = (Get-Command git.exe -ErrorAction Stop).Source

function Run-Case([string] $Name, [bool] $MissingGit) {
    $root = Join-Path $base $Name
    $store = Join-Path $base ($Name + '-store')
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $root 'input.txt'), 'fixture input')
    if ($MissingGit) {
        & $git -C $root init -q
        if ($LASTEXITCODE -ne 0) { throw 'git init failed' }
        & $git -C $root add input.txt
        if ($LASTEXITCODE -ne 0) { throw 'git add failed' }
    } else {
        New-Item -ItemType Directory -Path (Join-Path $root '.git') | Out-Null
    }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = $root
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in @('run', '--root', $root, '--store', $store, '--key', $Name,
            '--observer', 'overlay', '--', $env:ComSpec, '/d', '/c', 'type input.txt')) {
        $start.ArgumentList.Add($arg)
    }
    if ($MissingGit) {
        $start.Environment.Clear()
        $start.Environment['SystemRoot'] = $env:SystemRoot
        $start.Environment['WINDIR'] = $env:SystemRoot
        $start.Environment['SYSTEMDRIVE'] = $env:SystemDrive
        $start.Environment['COMSPEC'] = $env:ComSpec
        $start.Environment['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    }
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_REPORT'] = 'off'
    $process = [Diagnostics.Process]::Start($start)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(90000)) {
        $process.Kill($true)
        throw "$Name timed out"
    }
    $output = $stdout.GetAwaiter().GetResult()
    $errors = $stderr.GetAwaiter().GetResult()
    Write-Host $output
    Write-Host $errors
    if ($process.ExitCode -ne 0 -or $output -notmatch 'fixture input' -or
        $errors -notmatch 'stoop: not recorded: cannot list the Git index:' -or
        (Test-Path -LiteralPath (Join-Path $store ('proofs\' + $Name + '.json')))) {
        throw "$Name did not preserve the unrecorded fallback"
    }
    if ($MissingGit) {
        if ($errors -notmatch 'git could not be started: .+') { throw 'missing Git error lacked the OS reason' }
    } elseif ($errors -notmatch 'git exited with .*128.*fatal:') {
        throw 'Git exit error lacked the status and first stderr line'
    }
    Write-Host "PASS GIT_ERROR $Name"
}

$failures = [Collections.Generic.List[string]]::new()
foreach ($case in @(@('missing-git', $true), @('git-exit', $false))) {
    try { Run-Case $case[0] $case[1] } catch { $failures.Add("$($case[0]): $_"); Write-Host "FAIL GIT_ERROR $($case[0]): $_" }
}
if ($failures.Count -gt 0) { throw ($failures -join '; ') }
