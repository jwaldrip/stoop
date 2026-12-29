$ErrorActionPreference = 'Stop'

$base = Join-Path $env:RUNNER_TEMP ('stoop-semantics-' + [guid]::NewGuid().ToString('N'))
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$pwsh = Join-Path $PSHOME 'pwsh.exe'
$gitDir = Split-Path -Parent (Get-Command git.exe -ErrorAction Stop).Source
$script:failed = $false
$script:used = 'first'
$script:unused = 'first'
$script:outputFile = $null
$script:unrelated = $null
New-Item -ItemType Directory -Path $base -Force | Out-Null

function New-Fixture([string] $Name, [bool] $Git = $true) {
    $script:work = Join-Path (Join-Path $base $Name) 'work'
    $script:store = Join-Path (Join-Path $base $Name) 'store'
    $script:outputFile = $null
    $script:unrelated = $null
    New-Item -ItemType Directory -Path $script:work, $script:store -Force | Out-Null
    if ($Git) {
        & git -C $script:work init -q
        if ($LASTEXITCODE -ne 0) { throw "git init failed for $Name" }
    }
}

# Marks a pattern git-ignored in this fixture only, so its names stay out of Git's listing.
function Add-GitIgnore([string] $Pattern) {
    Add-Content -LiteralPath (Join-Path $script:work '.git\info\exclude') -Value $Pattern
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
    $start.Environment['PATH'] = "$gitDir;$env:SystemRoot\System32;$env:SystemRoot"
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
        Add-GitIgnore 'a/b/c'
        $cmd = 'if ([IO.File]::Exists("a/b/c")) { "LOOKUP=present" } else { "LOOKUP=absent" }; "COMMAND_EXECUTED"'
        $first = Invoke-Step 's1-first' 'recorded' $cmd
        if ($first.Out -notmatch '(?m)^LOOKUP=absent\r?$') { throw 'initial lookup was not absent' }
        $null = Invoke-Step 's1-unchanged' 'skip' $cmd
        New-Item -ItemType Directory -Path (Join-Path $script:work 'z\b') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $script:work 'z\b\c'), "other`n")
        $null = Invoke-Step 's1-other-ancestor' 'skip' $cmd
        New-Item -ItemType Directory -Path (Join-Path $script:work 'a\b') -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $script:work 'a\b\c'), "found`n")
        $null = Invoke-Step 's1-ignored' 'skip' $cmd
        & git -C $script:work add -f -- a/b/c
        if ($LASTEXITCODE -ne 0) { throw 'could not stage a/b/c' }
        $created = Invoke-Step 's1-created' 'recorded' $cmd
        if ($created.Out -notmatch '(?m)^LOOKUP=present\r?$') { throw 'created lookup was not present' }
        [IO.File]::Delete((Join-Path $script:work 'a\b\c'))
        $deleted = Invoke-Step 's1-deleted' 'recorded' $cmd
        if ($deleted.Out -notmatch '(?m)^LOOKUP=absent\r?$') { throw 'deleted lookup was not absent' }
    }

    Run-Case 'S2' {
        New-Fixture 's2'
        $path = Join-Path $script:work 'data'
        [IO.File]::WriteAllText($path, "initial`n")
        & git -C $script:work add -- data
        if ($LASTEXITCODE -ne 0) { throw 'could not stage data' }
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
        & git -C $script:work add -- counter
        if ($LASTEXITCODE -ne 0) { throw 'could not stage counter' }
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
        & git -C $script:work add -- target other/file
        if ($LASTEXITCODE -ne 0) { throw 'could not stage stat inputs' }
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
        & git -C $script:work add -- files/alpha other/file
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
        Add-GitIgnore 'files/gamma'
        [IO.File]::WriteAllText((Join-Path $dir 'gamma'), "ignored`n")
        $null = Invoke-Step 's5-ignored' 'skip' $cmd
        # An older proof from before beta existed could otherwise match again.
        New-Fixture 's5-remove'
        $dir = Join-Path $script:work 'files'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'alpha'), "first`n")
        [IO.File]::WriteAllText((Join-Path $dir 'beta'), "second`n")
        & git -C $script:work add -- files/alpha files/beta
        if ($LASTEXITCODE -ne 0) { throw 'could not stage listing names' }
        $null = Invoke-Step 's5-remove-first' 'recorded' $cmd
        [IO.File]::Delete((Join-Path $dir 'beta'))
        $removed = Invoke-Step 's5-removed' 'recorded' $cmd
        if ($removed.Out -match '(?m)^beta\r?$') { throw 'removed name remained in listing' }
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

    Run-Case 'T7-file' {
        New-Fixture 't7-file'
        Add-GitIgnore 'data'
        $path = Join-Path $script:work 'data'
        [IO.File]::WriteAllText($path, "first`n")
        $cmd = '[IO.File]::ReadAllText("data"); "COMMAND_EXECUTED"'
        $null = Invoke-Step 't7-file-first' 'recorded' $cmd
        $proof = (Get-Content -LiteralPath (Join-Path $script:store 'proofs\semantics.json') -Raw | ConvertFrom-Json).proofs[0]
        $prefix = @($proof.inputs | Where-Object { $_.path -eq 'data' -and $_.id -eq 'a' })
        if ($prefix.Count -ne 1) { throw 'ignored file prefix was not recorded as absent' }
        [IO.File]::WriteAllText($path, "untracked edit`n")
        $null = Invoke-Step 't7-file-ignored' 'skip' $cmd
        & git -C $script:work add -f -- data
        if ($LASTEXITCODE -ne 0) { throw 'could not stage data' }
        $added = Invoke-Step 't7-file-added' 'recorded' $cmd
        if ($added.Out -notmatch '(?m)^untracked edit\r?$') { throw 'staged content was not read' }
        [IO.File]::WriteAllText($path, "tracked edit`n")
        $changed = Invoke-Step 't7-file-tracked' 'recorded' $cmd
        if ($changed.Out -notmatch '(?m)^tracked edit\r?$') { throw 'tracked edit was not read' }
    }

    Run-Case 'T7-dir' {
        New-Fixture 't7-dir'
        Add-GitIgnore 'generated/'
        $dir = Join-Path $script:work 'generated\deep'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $dir 'input'), "first`n")
        [IO.File]::WriteAllText((Join-Path $dir 'other'), "other`n")
        $cmd = '[IO.File]::ReadAllText("generated/deep/input"); "COMMAND_EXECUTED"'
        $null = Invoke-Step 't7-dir-first' 'recorded' $cmd
        $proof = (Get-Content -LiteralPath (Join-Path $script:store 'proofs\semantics.json') -Raw | ConvertFrom-Json).proofs[0]
        $prefix = @($proof.inputs | Where-Object { $_.path -eq 'generated' -or $_.path -like 'generated/*' })
        if ($prefix.Count -ne 1 -or $prefix[0].path -ne 'generated' -or $prefix[0].id -ne 'a') {
            throw 'top-most ignored directory was not the only prefix input'
        }
        [IO.File]::WriteAllText((Join-Path $dir 'input'), "untracked edit`n")
        $null = Invoke-Step 't7-dir-ignored' 'skip' $cmd
        & git -C $script:work add -f -- generated/deep/other
        if ($LASTEXITCODE -ne 0) { throw 'could not stage generated/deep/other' }
        $null = Invoke-Step 't7-dir-added' 'recorded' $cmd
    }

    Run-Case 'T8-control' {
        New-Fixture 't8-control'
        $path = Join-Path $script:work 'counter'
        [IO.File]::WriteAllText($path, '0')
        & git -C $script:work add -- counter
        if ($LASTEXITCODE -ne 0) { throw 'could not stage counter' }
        $cmd = '$n = [int][IO.File]::ReadAllText("counter"); [IO.File]::WriteAllText("counter", [string]($n + 1)); "COMMAND_EXECUTED"'
        $null = Invoke-Step 't8-control-first' 'recorded' $cmd
        $null = Invoke-Step 't8-control-second' 'recorded' $cmd
        if ([IO.File]::ReadAllText($path) -ne '2') { throw 'tracked counter did not reach 2' }
    }

    Run-Case 'T8' {
        New-Fixture 't8'
        Add-GitIgnore 'counter'
        $path = Join-Path $script:work 'counter'
        [IO.File]::WriteAllText($path, '0')
        $cmd = '$n = [int][IO.File]::ReadAllText("counter"); [IO.File]::WriteAllText("counter", [string]($n + 1)); "COMMAND_EXECUTED"'
        $null = Invoke-Step 't8-first' 'recorded' $cmd
        if ([IO.File]::ReadAllText($path) -ne '1') { throw 'untracked counter did not reach 1' }
        $null = Invoke-Step 't8-second' 'skip' $cmd
        if ([IO.File]::ReadAllText($path) -ne '1') { throw 'untracked counter ran twice' }
    }

    Run-Case 'T5' {
        New-Fixture 't5' $false
        $path = Join-Path $script:work 'data'
        [IO.File]::WriteAllText($path, "first`n")
        $cmd = '[IO.File]::ReadAllText("data"); "COMMAND_EXECUTED"'
        $null = Invoke-Step 't5-first' 'recorded' $cmd
        $null = Invoke-Step 't5-unchanged' 'skip' $cmd
        [IO.File]::WriteAllText($path, "changed`n")
        $changed = Invoke-Step 't5-edited' 'recorded' $cmd
        if ($changed.Out -notmatch '(?m)^changed\r?$') { throw 'non-Git edit was not read' }
    }

    Run-Case 'G1' {
        New-Fixture 'g1'
        [IO.File]::WriteAllText((Join-Path $script:work 'data'), "tracked`n")
        & git -C $script:work add -- data
        if ($LASTEXITCODE -ne 0) { throw 'could not stage data' }
        & git -C $script:work -c 'user.name=Stoop Test' -c 'user.email=stoop@example.org' -c 'commit.gpgsign=false' commit -qm first
        if ($LASTEXITCODE -ne 0) { throw 'could not create first commit' }
        $before = (& git -C $script:work rev-parse HEAD)
        $cmd = '[void][IO.File]::ReadAllText(".git/HEAD"); & git rev-parse HEAD; "COMMAND_EXECUTED"'
        $null = Invoke-Step 'g1-first' 'recorded' $cmd
        $proof = (Get-Content -LiteralPath (Join-Path $script:store 'proofs\semantics.json') -Raw | ConvertFrom-Json).proofs[0]
        $gitPaths = @(@($proof.inputs) + @($proof.outputs) | Where-Object { $_.path -eq '.git' -or $_.path -like '.git/*' })
        if ($gitPaths.Count -ne 0) { throw '.git appeared in the proof' }
        & git -C $script:work -c 'user.name=Stoop Test' -c 'user.email=stoop@example.org' -c 'commit.gpgsign=false' commit --allow-empty -qm second
        if ($LASTEXITCODE -ne 0) { throw 'could not create second commit' }
        $after = (& git -C $script:work rev-parse HEAD)
        if ($before -eq $after) { throw 'commit did not change HEAD' }
        $null = Invoke-Step 'g1-new-commit' 'skip' $cmd
    }

    Run-Case 'G1-WRITE' {
        New-Fixture 'g2'
        $path = Join-Path $script:work '.git\semantics-test'
        $cmd = '[IO.File]::WriteAllText(".git/semantics-test", "written"); "COMMAND_EXECUTED"'
        $null = Invoke-Step 'g2-first' 'recorded' $cmd
        if (-not [IO.File]::Exists($path)) { throw '.git write did not occur' }
        $proof = (Get-Content -LiteralPath (Join-Path $script:store 'proofs\semantics.json') -Raw | ConvertFrom-Json).proofs[0]
        $gitPaths = @(@($proof.inputs) + @($proof.outputs) | Where-Object { $_.path -eq '.git' -or $_.path -like '.git/*' })
        if ($gitPaths.Count -ne 0) { throw '.git appeared in the proof' }
        [IO.File]::Delete($path)
        $null = Invoke-Step 'g2-git-write' 'skip' $cmd
    }

    Run-Case 'G2' {
        New-Fixture 'g2-epoch'
        [IO.File]::WriteAllText((Join-Path $script:work 'data'), "tracked`n")
        & git -C $script:work add -- data
        if ($LASTEXITCODE -ne 0) { throw 'could not stage data' }
        & git -C $script:work -c 'user.name=Stoop Test' -c 'user.email=stoop@example.org' -c 'commit.gpgsign=false' commit -qm first
        if ($LASTEXITCODE -ne 0) { throw 'could not create commit' }
        $cmd = '[void][IO.File]::ReadAllText("data"); "COMMAND_EXECUTED"'
        $null = Invoke-Step 'g2-epoch-base' 'recorded' $cmd
        $script:store = Join-Path (Join-Path $base 'g2-epoch') 'changed-store'
        New-Item -ItemType Directory -Path $script:store -Force | Out-Null
        $cmd = '[void][IO.File]::ReadAllText("data"); & git config --local stoop.probe changed; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; "COMMAND_EXECUTED"'
        $null = Invoke-Step 'g2-epoch-changed' 'recorded' $cmd
        $proof = (Get-Content -LiteralPath (Join-Path $script:store 'proofs\semantics.json') -Raw | ConvertFrom-Json).proofs[0]
        $input = @($proof.inputs | Where-Object { $_.path -eq 'data' })
        if ($input.Count -ne 1 -or $null -ne $input[0].oid) { throw 'Windows emitted a Git blob id' }
    }

    Run-Case 'G3' {
        New-Fixture 'g3'
        [IO.File]::WriteAllText((Join-Path $script:work '.stoopignore'), ".git`n")
        & git -C $script:work add -- .stoopignore
        if ($LASTEXITCODE -ne 0) { throw 'could not stage .stoopignore' }
        $cmd = '[void][IO.File]::ReadAllText(".git/HEAD"); "COMMAND_EXECUTED"'
        $null = Invoke-Step 'g3-first' 'recorded' $cmd
        & git -C $script:work config --local stoop.probe changed
        if ($LASTEXITCODE -ne 0) { throw 'could not change Git config' }
        $null = Invoke-Step 'g3-ignored' 'skip' $cmd
    }

    Run-Case 'ROOT-LISTING' {
        New-Fixture 'root-listing'
        [IO.File]::WriteAllText((Join-Path $script:work 'first'), "first`n")
        & git -C $script:work add -- first
        if ($LASTEXITCODE -ne 0) { throw 'could not stage first' }
        $cmd = '[IO.Directory]::GetFileSystemEntries(".") | ForEach-Object { [IO.Path]::GetFileName($_) }; "COMMAND_EXECUTED"'
        $null = Invoke-Step 'root-listing-first' 'recorded' $cmd
        [IO.File]::WriteAllText((Join-Path $script:work 'second'), "second`n")
        & git -C $script:work add -- second
        if ($LASTEXITCODE -ne 0) { throw 'could not stage second' }
        $null = Invoke-Step 'root-listing-added' 'skip' $cmd
    }
} finally {
    Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failed) { Write-Host 'overall: FAIL'; exit 1 }
Write-Host 'overall: PASS'
exit 0
