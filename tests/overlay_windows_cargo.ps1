$ErrorActionPreference = 'Stop'
$base = Join-Path $env:RUNNER_TEMP ("stoop-cargo-" + [guid]::NewGuid().ToString('N'))
$checkout = Join-Path $base 'checkout'
$store = Join-Path $base 'store'
New-Item -ItemType Directory -Path (Join-Path $checkout 'src') -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $checkout 'Cargo.toml'), "[package]`nname = 'overlay-fixture'`nversion = '0.1.0'`nedition = '2021'`n")
[IO.File]::WriteAllText((Join-Path $checkout 'src\main.rs'), 'fn main() { println!("overlay fixture"); }')
$cargo = (Get-Command cargo.exe -ErrorAction Stop).Source
$binary = Join-Path $env:GITHUB_WORKSPACE 'target\debug\stoop.exe'
$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $binary
$start.WorkingDirectory = $checkout
$start.UseShellExecute = $false
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
foreach ($arg in @('run', '--observer', 'overlay', '--root', $checkout, '--store', $store,
        '--key', 'cargo-fixture', '--allow-network', '--', $cargo, 'build', '--offline')) {
    $start.ArgumentList.Add($arg)
}
$start.Environment['STOOP_SHIMS'] = 'off'
$start.Environment['STOOP_DEBUG'] = '1'
$start.Environment['STOOP_SMB_TRACE'] = '1'
$start.Environment['STOOP_REPORT'] = 'off'
$start.Environment['PATH'] = "$env:SystemRoot\System32;$env:SystemRoot"
$start.Environment.Remove('RUNNER_TOOL_CACHE') | Out-Null
$process = [Diagnostics.Process]::Start($start)
$out = $process.StandardOutput.ReadToEndAsync()
$err = $process.StandardError.ReadToEndAsync()
if (-not $process.WaitForExit(120000)) { $process.Kill(); throw 'Cargo fixture timed out' }
$output = $out.GetAwaiter().GetResult()
$errors = $err.GetAwaiter().GetResult()
Write-Host $output
Write-Host $errors
if ($process.ExitCode -ne 0 -or $errors -notmatch 'stoop: recorded') { throw 'Cargo fixture did not record a proof' }
$proof = (Get-Content -LiteralPath (Join-Path $store 'proofs\cargo-fixture.json') -Raw | ConvertFrom-Json).proofs[0]
if ($proof.provenance.tracer -ne 'overlay-smb') { throw 'Cargo fixture used the wrong observer' }
$inputs = @($proof.inputs | ForEach-Object { $_.path -replace '\\', '/' })
foreach ($expected in @('Cargo.toml', 'src/main.rs')) {
    if ($inputs -notcontains $expected) { throw "Cargo proof missing $expected" }
}
if (-not (Test-Path -LiteralPath (Join-Path $checkout 'target\debug\overlay-fixture.exe'))) { throw 'Cargo build output missing from checkout' }
if (Test-Path -LiteralPath (Join-Path $base '.checkout.stoop-overlay-marker')) { throw 'Cargo overlay marker survived' }
$mapping = @(net.exe use | Where-Object { $_ -match '\\\\(?:127\.0\.0\.1|(?:0{1,4}-){7}0{0,3}1\.ipv6-literal\.net)\\ovnfs(?:\s|$)' })
if ($mapping.Count) { throw "Cargo overlay mapping survived: $mapping" }
Write-Host 'CARGO_OVERLAY_OK'
Remove-Item -LiteralPath $base -Recurse -Force
