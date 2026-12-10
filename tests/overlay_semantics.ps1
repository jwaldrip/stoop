$ErrorActionPreference = 'Stop'

$base = Join-Path $env:RUNNER_TEMP ('stoop-semantics-' + [guid]::NewGuid().ToString('N'))
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$pwsh = Join-Path $PSHOME 'pwsh.exe'
$script:failed = $false
$script:used = 'first'
$script:unused = 'first'
$script:outputFile = $null
$script:unrelated = $null
New-Item -ItemType Directory -Path $base -Force | Out-Null

function New-Fixture([string] $Name) {
    $script:work = Join-Path (Join-Path $base $Name) 'work'
    $script:store = Join-Path (Join-Path $base $Name) 'store'
    $script:outputFile = $null
    $script:unrelated = $null
    New-Item -ItemType Directory -Path $script:work, $script:store -Force | Out-Null
    & git -C $script:work init -q
    if ($LASTEXITCODE -ne 0) { throw "git init failed for $Name" }
}

function Invoke-Step([string] $Label, [string] $Expected, [string] $Command) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $binary
    $start.WorkingDirectory = $script:work
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in @('run', '--root', $script:work, '--store', $script:store,
            '--observer', 'overlay', '--key', 'semantics', '--', $pwsh,
            '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', $Command)) {
        $start.ArgumentList.Add($arg)
    }
    foreach ($name in @('GITHUB_OUTPUT', 'GITHUB_ENV', 'GITHUB_PATH', 'GITHUB_STATE',
            'GITHUB_STEP_SUMMARY', 'STOOP_OFF', 'STOOP_FULL', 'STOOP_NO_RECORD',
            'STOOP_TEST_NO_BOUND_PRIORS', 'STOOP_TEST_NO_FILE_COMMAND_CHECK', 'RUNNER_TOOL_CACHE')) {
        $start.Environment.Remove($name) | Out-Null
    }
    $start.Environment['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
    $start.Environment['STOOP_SHIMS'] = 'off'
    $start.Environment['STOOP_REPORT'] = 'off'
    $start.Environment['STOOP_DEBUG'] = '1'
    $start.Environment['SEMANTICS_USED'] = $script:used
    $start.Environment['SEMANTICS_UNUSED'] = $script:unused
    if ($null -ne $script:outputFile) { $start.Environment['GITHUB_OUTPUT'] = $script:outputFile }
    if ($null -ne $script:unrelated) { $start.Environment['SEMANTICS_UNRELATED'] = $script:unrelated }

    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(120000)) {
            $process.Kill($true)
            throw "$Label timed out"
        }
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw "$Label exited $($process.ExitCode)`n$stdout`n$stderr" }
        if ($Expected -eq 'recorded' -and
            ($stderr -notmatch '(?m)^stoop: recorded \d+ inputs for semantics\r?$' -or
             $stdout -notmatch '(?m)^COMMAND_EXECUTED\r?$')) {
            throw "$Label did not execute and record`n$stdout`n$stderr"
        }
        if ($Expected -eq 'skip' -and
            ($stderr -notmatch '(?m)^stoop: skip semantics:' -or
             $stdout -match '(?m)^COMMAND_EXECUTED\r?$')) {
            throw "$Label did not skip`n$stdout`n$stderr"
        }
        return [pscustomobject]@{ Out = $stdout; Err = $stderr }
    } finally {
        $process.Dispose()
    }
}

function Run-Case([string] $Name, [scriptblock] $Body) {
    try {
        & $Body
        Write-Host "PASS $Name"
    } catch {
        Write-Host "FAIL $Name"
        Write-Host $_.Exception.Message
        $script:failed = $true
    }
}

try {
    Run-Case 'S1' {
        New-Fixture 's1'
        $cmd = 'if ([IO.File]::Exists("a/b/c")) { "LOOKUP=present" } else { "LOOKUP=absent" }; "COMMAND_EXECUTED"'
        $first = Invoke-Step 's1-first' 'recorded' $cmd
        if ($first.Out -notmatch '(?m)^LOOKUP=absent\r?$') { throw 'initial lookup was not absent' }
        $null = Invoke-Step 's1-unchanged' 'skip' $cmd
        New-Item -ItemType Directory -Path (Join-Path $script:work 'z\b') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $script:work 'z\b\c'), "other`n")
        $null = Invoke-Step 's1-other-ancestor' 'skip' $cmd
        New-Item -ItemType Directory -Path (Join-Path $script:work 'a\b') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $script:work 'a\b\c'), "found`n")
        $created = Invoke-Step 's1-created' 'recorded' $cmd
        if ($created.Out -notmatch '(?m)^LOOKUP=present\r?$') { throw 'created lookup was not present' }
    }

    Run-Case 'S2' {
        New-Fixture 's2'
        $path = Join-Path $script:work 'data'
        [IO.File]::WriteAllText($path, "initial`n")
        $cmd = '$value = [IO.File]::ReadAllText("data"); [IO.File]::WriteAllText("data", $value); "COMMAND_EXECUTED"'
        $null = Invoke-Step 's2-first' 'recorded' $cmd
        $null = Invoke-Step 's2-same-bytes' 'skip' $cmd
        [IO.File]::WriteAllText($path, "different content`n")
        $null = Invoke-Step 's2-edited' 'recorded' $cmd
        if ([IO.File]::ReadAllText($path) -ne "different content`n") { throw 'edited content was lost' }
    }

    Run-Case 'S3' {
        New-Fixture 's3'
        $path = Join-Path $script:work 'counter'
        [IO.File]::WriteAllText($path, '0')
        $cmd = '$n = [int][IO.File]::ReadAllText("counter"); [IO.File]::WriteAllText("counter", [string]($n + 1)); "COMMAND_EXECUTED"'
        foreach ($n in 1..3) {
            $null = Invoke-Step "s3-$n" 'recorded' $cmd
            if ([IO.File]::ReadAllText($path) -ne [string]$n) { throw "counter did not reach $n" }
        }
    }

    Run-Case 'S4' {
        New-Fixture 's4'
        $path = Join-Path $script:work 'target'
        [IO.File]::WriteAllText($path, "unchanged bytes`n")
        $other = Join-Path $script:work 'other'
        New-Item -ItemType Directory -Path $other -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $other 'file'), "unread`n")
        [IO.File]::SetLastWriteTimeUtc($path, [datetime]::SpecifyKind([datetime]'2020-01-01', [DateTimeKind]::Utc))
        $size = ([IO.FileInfo]::new($path)).Length
        $cmd = 'if ([IO.File]::Exists("target")) { [IO.File]::GetLastWriteTimeUtc("target").Year } else { "MISSING" }; "COMMAND_EXECUTED"'
        $first = Invoke-Step 's4-first' 'recorded' $cmd
        if ($first.Out -notmatch '(?m)^2020\r?$') { throw 'initial metadata was not observed' }
        $null = Invoke-Step 's4-unchanged' 'skip' $cmd
        [IO.File]::WriteAllText((Join-Path $other 'file'), "different unread content`n")
        $null = Invoke-Step 's4-unread' 'skip' $cmd
        [IO.File]::SetLastWriteTimeUtc($path, [datetime]::SpecifyKind([datetime]'2021-01-01', [DateTimeKind]::Utc))
        $null = Invoke-Step 's4-mtime' 'skip' $cmd
        [IO.File]::WriteAllText($path, "different bytes`n")
        if (([IO.FileInfo]::new($path)).Length -ne $size) { throw 'S4 content control changed the file size' }
        $null = Invoke-Step 's4-content' 'recorded' $cmd
        [IO.File]::Delete($path)
        $deleted = Invoke-Step 's4-deleted' 'recorded' $cmd
        if ($deleted.Out -notmatch '(?m)^MISSING\r?$') { throw 'deleted target was not absent' }
    }

    Run-Case 'S5' {
        New-Fixture 's5'
        $dir = Join-Path $script:work 'files'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'alpha'), "first`n")
        $other = Join-Path $script:work 'other'
        New-Item -ItemType Directory -Path $other -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $other 'file'), "unread`n")
        & git -C $script:work add -- files/alpha
        if ($LASTEXITCODE -ne 0) { throw 'could not stage alpha' }
        $cmd = '[IO.Directory]::GetFileSystemEntries("files") | ForEach-Object { [IO.Path]::GetFileName($_) }; "COMMAND_EXECUTED"'
        $first = Invoke-Step 's5-first' 'recorded' $cmd
        if ($first.Out -notmatch '(?m)^alpha\r?$') { throw 'alpha missing from listing' }
        $null = Invoke-Step 's5-unchanged' 'skip' $cmd
        [IO.File]::WriteAllText((Join-Path $dir 'alpha'), "different unread content`n")
        $null = Invoke-Step 's5-content-attributes' 'recorded' $cmd
        [IO.File]::WriteAllText((Join-Path $other 'file'), "different unread content`n")
        $null = Invoke-Step 's5-unenumerated' 'skip' $cmd
        Write-Host 'PASS S5 attributes: enumerated content reran; unenumerated content skipped'
        [IO.File]::WriteAllText((Join-Path $dir 'beta'), "new`n")
        & git -C $script:work add -- files/beta
        if ($LASTEXITCODE -ne 0) { throw 'could not stage beta' }
        $added = Invoke-Step 's5-added' 'recorded' $cmd
        if ($added.Out -notmatch '(?m)^beta\r?$') { throw 'beta missing from listing' }
    }

    Run-Case 'S6' {
        New-Fixture 's6'
        $script:outputFile = Join-Path (Join-Path $base 's6') 'github-output'
        $script:unrelated = Join-Path (Join-Path $base 's6') 'unrelated'
        [IO.File]::WriteAllText($script:outputFile, '')
        $cmd = '[IO.File]::AppendAllText($env:GITHUB_OUTPUT, "v=seen`n"); "COMMAND_EXECUTED"'
        $first = Invoke-Step 's6-first' 'observe' $cmd
        if ([IO.File]::ReadAllText($script:outputFile) -ne "v=seen`n" -or
            $first.Out -notmatch '(?m)^COMMAND_EXECUTED\r?$' -or
            $first.Err -notmatch 'stoop: not recorded: it wrote a GitHub Actions file command') {
            throw "first file command was not executed and refused`n$($first.Err)"
        }
        [IO.File]::WriteAllText($script:outputFile, '')
        $second = Invoke-Step 's6-second' 'observe' $cmd
        if ([IO.File]::ReadAllText($script:outputFile) -ne "v=seen`n" -or
            $second.Out -notmatch '(?m)^COMMAND_EXECUTED\r?$' -or
            $second.Err -notmatch 'stoop: not recorded: it wrote a GitHub Actions file command') {
            throw "second file command was not executed and refused`n$($second.Err)"
        }
        $control = '[IO.File]::AppendAllText($env:SEMANTICS_UNRELATED, "x"); "COMMAND_EXECUTED"'
        $null = Invoke-Step 's6-control-first' 'recorded' $control
        $null = Invoke-Step 's6-control-second' 'skip' $control
        if ([IO.File]::ReadAllText($script:unrelated) -ne 'x') { throw 'unrelated output did not run exactly once' }
        Write-Host 'S6 unrelated output: recorded then skipped'
    }

    Run-Case 'S7' {
        New-Fixture 's7'
        $cmd = '"VALUE=$env:SEMANTICS_USED"; "COMMAND_EXECUTED"'
        $script:used = 'first'
        $script:unused = 'first'
        $first = Invoke-Step 's7-first' 'recorded' $cmd
        if ($first.Out -notmatch '(?m)^VALUE=first\r?$') { throw 'first environment value missing' }
        $null = Invoke-Step 's7-unchanged' 'skip' $cmd
        $script:unused = 'second'
        $null = Invoke-Step 's7-unused' 'skip' $cmd
        $script:used = 'second'
        $changed = Invoke-Step 's7-used' 'recorded' $cmd
        if ($changed.Out -notmatch '(?m)^VALUE=second\r?$') { throw 'changed environment value missing' }
    }
} finally {
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failed) { Write-Host 'overall: FAIL'; exit 1 }
Write-Host 'overall: PASS'
exit 0
