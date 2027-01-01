# Security policy

## Private reports

Use [Report a vulnerability](https://github.com/van-gogh/Kleno/security/advisories/new) when GitHub private reporting is enabled. If the form is unavailable, use a private channel on the [maintainer profile](https://github.com/van-gogh). If none is listed, request a private contact in a public issue **without mentioning the vulnerability, affected feature or reproduction**. Wait for a private channel before sharing details. Do not open a public proof-of-concept PR.

Include the tag or commit, package format, Windows build, privilege level, expected protection, observed impact and minimal steps with synthetic data. Remove usernames, paths, process command lines, registry contents and secrets. Report unexpected elevation, a bypass of protection or confirmation, unsafe traversal and disclosure of local data this way. Coordinate disclosure with maintainers.

## Supported versions

| Line | Scope |
| --- | --- |
| Current main and v0.1.0-preview | Security reports accepted for the read-only Windows 11 x64 preview |
| v1.0 | Current-user actions require same-commit guest acceptance |
| Older snapshots and custom write builds | No backport commitment |

## Trust boundaries

- **Default host.** Development builds use `readonly-host` and 13 read commands. Packaged full-write builds restrict changes to reviewed user actions. Interactive uninstall and machine changes are disabled. A normal process loads the local UI. Elevated or indeterminate privilege stops startup before WebView2.
- **Selection.** Scans start empty. Treat IPC as untrusted. The backend owns the catalog, paths, rules and versions. A normal draft rejects high-risk items. A separate, explicit high-risk confirmation names one candidate, scan and plan version. It grants no execution authority. Protected and read-only items always fail confirmation.
- **Protected data.** Never modify protected directories, system components, repositories, credential stores, databases, backups or the vault as cleanup targets. Reject unknown rules and changed identities. Never unregister a WSL distribution, delete its registration, clean its filesystem or VHDX, or infer permission from a missing shortcut.
- **Quarantine design.** Check all ancestors and the private vault, pin the NTFS handle, compare volume and 128-bit file ID, and recheck before a same-volume rename. Skip alternate links, junctions, cloud placeholders and occupied destinations. Flush intent before the change and record completion afterward. Restoration must fail on a conflict. Purge requires a separate identity check and confirmation.
- **Registry design.** Limit changes to approved HKCU values. Persist the user SID, view, key, name, type, existence and original bytes before changing one value. Protect sensitive backups with DPAPI. Rollback checks the recorded post-change state and refuses to overwrite intervening edits.

## Limits and testing

Scans may be incomplete due to access restrictions, depth and entry limits, or concurrent changes. Reclaimable bytes are estimates. Browser samples exercise no Windows APIs. Installer and runtime storage are separate from the read-only maintenance policy.

Development builds default to `readonly-host`. Packaged `full-write` releases require a passing `guest` job on the same commit. The static `reviewed_actions` allowlist limits operations to current-user quarantine, restore, permanent purge, HKCU `Run` toggles, user Startup `.lnk` toggles, toggling least-privilege tasks with a single logon trigger, revealing scanned disk nodes in Explorer, and saving settings. Machine-level writes and interactive uninstall remain disabled.

Local tests use memory doubles. Passing the guest job alone never expands the allowlist. Only actions reviewed against passing positive and negative tests on the release commit may enter it.

### Disposable guest exception

Only the explicit opt-in [GitHub Actions guest job](.github/workflows/ci.yml) on a disposable GitHub-hosted `windows-latest` VM may run ignored native tests. Never enable this exception locally, on self-hosted runners or through environment flags alone. Retain runner, job, opt-in and scratch-root checks. Use read-only checkout permissions and no release secrets.

The administrator parent may prepare the sandbox and temporary account and verify elevated rejection before WebView2. Run maintenance cases in a fresh non-administrator standard-user process with its dedicated profile loaded. Verify a distinct SID, non-elevated token, integrity, actual HKCU mapping and user DPAPI before proceeding. Use ephemeral credentials only in memory. Run each expected case with `--ignored --exact --test-threads=1`, and fail on missing or skipped cases.

Allow only manifest-listed synthetic resources bound to this run and user.

- Private Kleno test settings, vaults, backups and audit files under that profile, a unique NTFS subdirectory under its LocalAppData Temp, isolated runner scratch fixtures and a fresh `HKCU\Software\KlenoCiSandbox-*` key.
- One uniquely named inert value under that user's `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and one unique inert `.lnk` directly in that user's Startup folder. Never trigger login or launch either target.
- One unique test namespace containing only the user's low-privilege single-logon synthetic task. Never run the task or alter another definition.

Stop on collisions, ownership or identity changes, unexpected privileges or sentinel changes. Clean up only unchanged individual objects proven to belong to the run. Leave uncertain objects for VM disposal. No recursive cleanup, host writes, system maintenance, real user data, other profiles, existing startup entries, production applications or changes to the checkout and test binaries by the child. Retain only redacted case names, counts, result codes, platform and commit evidence. Never upload raw fixtures, registry data, backups, command lines, tokens or credentials.
