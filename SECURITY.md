# Security policy

## Private reports

Use [Report a vulnerability](https://github.com/van-gogh/Kleno/security/advisories/new) when GitHub private reporting is enabled. If the form is unavailable, use a private channel on the [maintainer profile](https://github.com/van-gogh). If none is listed, request a private contact in a public issue **without mentioning the vulnerability, affected feature or reproduction**. Wait for a private channel before sharing details. Do not open a public proof-of-concept PR.

Include the tag or commit, package format, Windows build, privilege level, expected protection, observed impact and minimal steps with synthetic data. Remove usernames, paths, process command lines, registry contents and secrets. Report unexpected elevation, a bypass of protection or confirmation, unsafe traversal and disclosure of local data this way. Coordinate disclosure with maintainers.

## Supported versions

| Line | Scope |
| --- | --- |
| Current main and v0.1.0-preview | Security reports accepted for the read-only Windows 11 x64 preview |
| v0.2.0 | Planned, no supported write release |
| Older snapshots and custom write builds | No backport commitment |

## Trust boundaries

- **Default host.** The shipped application uses `readonly-host` and eight read commands. No cleanup, uninstall, startup modification or registry write command is exposed. A normal process loads the local UI. Elevated or indeterminate privilege stops startup before WebView2.
- **Selection.** Scans start empty. Treat IPC as untrusted. The backend owns the catalog, paths, rules and versions. A normal draft rejects high-risk items. A separate, explicit high-risk confirmation names one candidate, scan and plan version. It grants no execution authority. Protected and read-only items always fail confirmation.
- **Protected data.** Never modify protected directories, system components, repositories, credential stores, databases, backups or the vault as cleanup targets. Reject unknown rules and changed identities. Never unregister a WSL distribution, delete its registration, clean its filesystem or VHDX, or infer permission from a missing shortcut.
- **Quarantine design.** Check all ancestors and the private vault, pin the NTFS handle, compare volume and 128-bit file ID, and recheck before a same-volume rename. Skip alternate links, junctions, cloud placeholders and occupied destinations. Flush intent before the change and record completion afterward. Restoration must fail on a conflict. Purge requires a separate identity check and confirmation.
- **Registry design.** Limit changes to approved HKCU values. Persist the user SID, view, key, name, type, existence and original bytes before changing one value. Protect sensitive backups with DPAPI. Rollback checks the recorded post-change state and refuses to overwrite intervening edits.

## Limits and testing

Scans may be incomplete due to access restrictions, depth and entry limits, or concurrent changes. Reclaimable bytes are estimates. Browser samples exercise no Windows APIs. Installer and runtime storage are separate from the read-only maintenance policy.

The executor's production acceptance lock stays closed even with `full-write`. Local tests use memory doubles. Ignored native tests require a dedicated [GitHub-hosted Windows job](.github/workflows/ci.yml), explicit opt-in and disposable scratch space. Only this job may exercise synthetic NTFS data and a fresh `HKCU\Software\KlenoCiSandbox-*` key. Its result alone does not authorize a writable release.
