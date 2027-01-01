# SPDX-License-Identifier: GPL-3.0-or-later
param([string]$ExpectedSid)
$ErrorActionPreference='Stop'
if ($env:USERNAME -notmatch '^Kle[0-9a-f]{14}$' -or $PSScriptRoot -ne (Join-Path $env:ProgramData $env:USERNAME)) { throw 'Requires isolated guest account' }
$report="$PSScriptRoot/results/report.txt"

function Stop-Guest([int]$Status) {
    Add-Content -LiteralPath $report "fail_stage=$stage rc=$Status"
    exit $Status
}

try {
    $stage='identity'
    Set-Content -LiteralPath $report 'stage=identity'
    $me=[Security.Principal.WindowsIdentity]::GetCurrent()
    if ($me.User.Value -ne $ExpectedSid -or
        [Security.Principal.WindowsPrincipal]::new($me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
        !(whoami.exe /groups /fo csv | Select-String -SimpleMatch 'S-1-16-8192')) { Stop-Guest 10 }
    $stage='profile'
    $local=[Environment]::GetFolderPath('LocalApplicationData')
    if (![IO.Path]::IsPathFullyQualified($local) -or $local -ne $env:LOCALAPPDATA) { Stop-Guest 11 }
    $stage='registry'
    $probe="Software\KlenoCiSandbox-$([Guid]::NewGuid().ToString('N'))"
    if (Test-Path "HKCU:\$probe") { Stop-Guest 12 }
    New-Item "HKCU:\$probe" | Out-Null
    if (!(Test-Path "Registry::HKEY_USERS\$ExpectedSid\$probe")) { Stop-Guest 13 }
    $stage='dpapi'
    $bytes=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
    $wrapped=[Security.Cryptography.ProtectedData]::Protect($bytes,$null,'CurrentUser')
    if ([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect($wrapped,$null,'CurrentUser')) -cne [Convert]::ToBase64String($bytes)) { Stop-Guest 14 }
    $stage='scratch'
    $env:RUNNER_TEMP=(New-Item -ItemType Directory -Path "$local\Temp\KlenoCiSandbox-$([Guid]::NewGuid().ToString('N'))").FullName
    $env:RUNNER_ENVIRONMENT='github-hosted'
    $env:GITHUB_JOB='guest'
    $env:RUNNER_OS='Windows'
    $env:GITHUB_ACTIONS='true'
    $env:KLENO_ALLOW_GUEST_NTFS_TESTS='1'

    $stage='manifest'
    $cases=@(Get-Content -LiteralPath "$PSScriptRoot/cases.txt" -Encoding utf8 |
        Where-Object { ![string]::IsNullOrWhiteSpace($_) })
    if ($cases.Count -ne 6 -or ($cases -cnotmatch '^(?:[a-z_]+::)+guest_[a-z_]+$') -or
        @($cases | Sort-Object -Unique).Count -ne 6) {
        Add-Content -LiteralPath $report "loaded=$($cases.Count)"
        Stop-Guest 15
    }

    $stage='tests'
    $PSNativeCommandUseErrorActionPreference=$false # Capture nonzero exit codes before failing.
    for ($i=0; $i -lt $cases.Count; $i++) {
        $case=$cases[$i]
        $lines=@(& "$PSScriptRoot/executor.exe" --ignored --exact $case --test-threads=1 --format pretty --color never 2>&1)
        $code=$LASTEXITCODE
        foreach ($line in $lines) {
            if ("$line" -cmatch '\bstage=(sandbox|runkey|runbackup|rundisable|runverify|runrestore|linkvault|linkfolder|linksave|linkproof|linkacl|linktarget|linkdisable|linkverify|linkcollision|linkrestore|linkbytes|register|taskbackup|proof(?:_(?:pin|open|meta|principal|trigger|action|acl(?:_(?:parse|owner|empty|ace|access|trustee|user))?|xml|state))?|disable|drift|restore|profile|stores|audit|settings|preferences|corrupt) HRESULT=0x[0-9A-F]{8}\b') {
                Add-Content -LiteralPath $report $Matches[0]
            }
        }
        $expected="test $case ... ok"
        $matched=@($lines -ceq $expected).Count
        $summaries=@($lines -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored;').Count
        if ($code -ne 0 -or $matched -ne 1 -or $summaries -ne 1) {
            Add-Content -LiteralPath $report "fail_case=$($i+1) rc=$code matched=$matched summaries=$summaries"
            exit 20
        }
        Add-Content -LiteralPath $report $expected
    }
    $stage='done'
    Add-Content -LiteralPath $report 'stage=done'
} catch {
    Stop-Guest 21
}
exit 0
