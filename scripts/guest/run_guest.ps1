# SPDX-License-Identifier: GPL-3.0-or-later
$ErrorActionPreference='Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or
    $env:GITHUB_JOB -ne 'guest' -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:KLENO_ALLOW_GUEST_NTFS_TESTS -ne '1' -or ![IO.Path]::IsPathFullyQualified($env:RUNNER_TEMP)) {
    throw 'Requires hosted guest job'
}
$admin=[Security.Principal.WindowsIdentity]::GetCurrent()
if (![Security.Principal.WindowsPrincipal]::new($admin).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Expected elevated parent' }
$app=@('-p','kleno-app','--locked','--no-default-features','--features','full-write,custom-protocol')
cargo build --release @app
if ($LASTEXITCODE -or !(Test-Path target/release/Kleno.exe)) { throw 'Release build failed' }
$gate=cargo test @app --bin Kleno -- gate_before_webview --exact
if ($LASTEXITCODE -or !($gate -cmatch '^test gate_before_webview \.\.\. ok$')) { throw 'Elevation gate failed' }
$messages=cargo test -p kleno-executor --lib --locked --no-default-features --features full-write --no-run --message-format=json
if ($LASTEXITCODE) { throw 'Executor build failed' }
$exe=@($messages | ConvertFrom-Json | Where-Object { $_.target.name -eq 'kleno_executor' -and $_.profile.test -and $_.executable })
if ($exe.Count -ne 1) { throw 'Ambiguous test artifact' }
$cases=@(
    'quarantine::ntfs::guest::guest_ntfs'
    'registry_backup::native::guest_registry'
    'guest::guest_quarantine_lifecycle'
    'startup::guest::guest_startup_run_and_link'
    'startup::guest::guest_startup_task_enabled'
    'guest::guest_settings_and_audit'
)
$listed=& $exe[0].executable --ignored --list
if ($LASTEXITCODE) { throw 'Cannot list tests' }
foreach ($case in $cases) {
    if ($listed -cnotcontains "${case}: test") { throw "Missing $case" }
}
Add-Type -Path "$PSScriptRoot/Logon.cs"
$name='Kle'+[Guid]::NewGuid().ToString('N').Substring(0,14)
$secret=ConvertTo-SecureString ('Q8!z'+[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(36))) -AsPlainText -Force
$dir=Join-Path $env:ProgramData $name
$account=$null
try {
    $account=New-LocalUser -Name $name -Password $secret
    $sid=$account.SID.Value
    if ($sid -eq $admin.User.Value) { throw 'Expected distinct SID' }
    foreach ($group in Get-LocalGroup) {
        $member=Get-LocalGroupMember -Group $group | Where-Object { $_.SID.Value -eq $sid }
        if ($group.SID.Value -eq 'S-1-5-32-545') {
            if (!$member) { Add-LocalGroupMember -Group $group -Member $account }
        } elseif ($member) { Remove-LocalGroupMember -Group $group -Member $account }
    }
    New-Item -ItemType Directory -Path $dir | Out-Null
    icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot secure guest binary' }
    Copy-Item -LiteralPath $exe[0].executable -Destination "$dir/executor.exe"
    Copy-Item -LiteralPath "$PSScriptRoot/child.ps1" -Destination $dir
    # One UTF-8 record per case, no BOM or trailing record separator.
    [IO.File]::WriteAllText("$dir/cases.txt",($cases -join "`n"),[Text.UTF8Encoding]::new($false))
    $out=New-Item -ItemType Directory -Path "$dir/results"
    icacls $out.FullName /grant "*${sid}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot grant results directory' }
    $shell=Join-Path $PSHOME pwsh.exe
    $command='"'+$shell+'" -NoProfile -NonInteractive -File "'+$dir+'\child.ps1" '+$sid
    $code=[Logon]::Run($name,$secret,$shell,$command,$dir)
    $report="$dir/results/report.txt"
    if (!(Test-Path -LiteralPath $report -PathType Leaf)) { throw "Missing guest report (exit $code)" }
    $result=@(Get-Content -LiteralPath $report -Encoding utf8)
    # The guest controls this file. Only emit fixed diagnostics and parent-owned test names.
    foreach ($line in $result) {
        if ($line -cmatch '^stage=(sandbox|runkey|runbackup|rundisable|runverify|runrestore|linkvault|linkfolder|linksave|linkproof|linkacl|linktarget|linkdisable|linkverify|linkcollision|linkrestore|linkbytes|register|taskbackup|proof(?:_(?:pin|open|meta|principal|trigger|action|acl(?:_(?:parse|owner|empty|ace|access|trustee|user))?|xml|state))?|disable|drift|restore|profile|stores|audit|settings|preferences|corrupt) HRESULT=0x[0-9A-F]{8}$' -or
            $line -cmatch '^fail_stage=(identity|profile|registry|dpapi|scratch|manifest|tests|done) rc=[0-9]{1,3}$' -or
            $line -cmatch '^loaded=[0-9]{1,10}$') { Write-Output $line }
        if ($line -cmatch '^fail_case=([1-6]) rc=-?[0-9]{1,10} matched=[0-9]{1,10} summaries=[0-9]{1,10}$') {
            Write-Output "$line case=$($cases[[int]$Matches[1]-1])"
        }
    }
    if ($code -ne 0) {
        $done=$result -ccontains 'stage=done'
        throw "Guest exited $code (done=$done)"
    }
    if ($result.Count -ne 8 -or $result[0] -cne 'stage=identity' -or $result[-1] -cne 'stage=done') {
        throw "Incomplete or unexpected guest report (records=$($result.Count))"
    }
    for ($i=0; $i -lt 6; $i++) {
        if ($result[$i+1] -cne "test $($cases[$i]) ... ok") { throw "Guest result mismatch for $($cases[$i])" }
    }
    foreach ($case in $cases) { Write-Output "test $case ... ok" }
    Write-Output 'stage=done'
} finally {
    $secret.Dispose()
    if ($account) { Remove-LocalUser -SID $account.SID }
}
