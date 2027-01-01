# SPDX-License-Identifier: GPL-3.0-or-later
param([string]$ExpectedSid)
$ErrorActionPreference='Stop'
if ($env:USERNAME -notmatch '^Kle[0-9a-f]{14}$' -or $PSScriptRoot -ne (Join-Path $env:ProgramData $env:USERNAME)) { throw 'Requires isolated guest account' }
$report="$PSScriptRoot/results/report.txt"
Set-Content $report 'stage=identity'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
if ($me.User.Value -ne $ExpectedSid -or
    [Security.Principal.WindowsPrincipal]::new($me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    !(whoami.exe /groups /fo csv | Select-String -SimpleMatch 'S-1-16-8192')) { exit 10 }
$local=[Environment]::GetFolderPath('LocalApplicationData')
if (![IO.Path]::IsPathFullyQualified($local) -or $local -ne $env:LOCALAPPDATA) { exit 11 }
$probe="Software\KlenoCiSandbox-$([Guid]::NewGuid().ToString('N'))"
if (Test-Path "HKCU:\$probe") { exit 12 }
New-Item "HKCU:\$probe" | Out-Null
if (!(Test-Path "Registry::HKEY_USERS\$ExpectedSid\$probe")) { exit 13 }
$bytes=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
$wrapped=[Security.Cryptography.ProtectedData]::Protect($bytes,$null,'CurrentUser')
if ([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect($wrapped,$null,'CurrentUser')) -cne [Convert]::ToBase64String($bytes)) { exit 14 }
$env:RUNNER_TEMP=(New-Item -ItemType Directory -Path "$local\Temp\KlenoCiSandbox-$([Guid]::NewGuid().ToString('N'))").FullName
$env:RUNNER_ENVIRONMENT='github-hosted'
$env:GITHUB_JOB='guest'
$env:RUNNER_OS='Windows'
$env:GITHUB_ACTIONS='true'
$env:KLENO_ALLOW_GUEST_NTFS_TESTS='1'
foreach ($case in Get-Content "$PSScriptRoot/cases.txt") {
    $lines=& "$PSScriptRoot/executor.exe" --ignored --exact $case --test-threads=1 --format pretty 2>&1
    $code=$LASTEXITCODE
    foreach ($line in $lines) {
        if ("$line" -cmatch 'stage=[a-z]+ HRESULT=0x[0-9A-F]{8}') { Add-Content $report $Matches[0] }
    }
    $expected="test $case ... ok"
    if ($code -or @($lines -ceq $expected).Count -ne 1 -or !($lines -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;')) { exit 20 }
    Add-Content $report $expected
}
exit 0
