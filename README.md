# Kleno

[简体中文](README_CN.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

Kleno is a Windows 11 x64 desktop tool for reviewing disk usage, installed applications, resource activity and startup behavior in one place. It uses Rust, Tauri 2, React and TypeScript.

**v1.0 for standard users** moves eligible files to a private same-volume vault by default. Restore the latest batch in one action without overwriting existing files. Isolation frees no space. Permanent purge requires native confirmation. Press Ctrl+, for protection lists, file age, vaults, backups and audit history.

## What you can inspect

| Module | What to look for |
| --- | --- |
| Cleanup | Review candidates, risk, estimated reclaimable space and file locks. The default temporary-file filter shows `.tmp` and `.temp` fragments older than seven days. |
| Applications | Inspect installed software, installation sources, potential leftovers and protection reasons. WSL distributions and virtual disks are protected. |
| Disk | Explore the current user directory with a colored treemap. Default traversal stops at eight levels or 8,192 entries per root. Totals can be partial. |
| Monitor | Watch CPU, memory, disk and network activity and inspect running processes. |
| Startup | Review startup sources, enabled state and recommendations before deciding what needs attention. |

## Choose a package

The [Releases page](https://github.com/van-gogh/Kleno/releases) is the distribution point for tagged builds. Both packages require the Microsoft Edge WebView2 Runtime already installed.

| Asset | Use |
| --- | --- |
| `Kleno-x64-portable.exe` | Launch the standalone executable with its embedded UI. No installer is required. |
| `Kleno-x64-setup.exe` | Run the NSIS installer for the current user. It installs the same application. |
| `SHA256SUMS.txt` | Contains the SHA-256 digest and final filename of each EXE. |

Before launching, download the checksum file from the same release and compare the full hash with the matching line. Substitute the setup filename if needed.

```powershell
Get-FileHash .\Kleno-x64-portable.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Stop on a mismatch. A checksum checks file integrity and does not establish publisher identity.

## Safety architecture

- **No initial selection.** The backend owns scan data and plan versions. Ordinary plans reject high-risk items. A separate backend confirmation must match one high-risk candidate ID, scan generation and plan version. Protected and read-only candidates cannot be confirmed by either route.
- **No elevated WebView2.** The desktop checks its token before creating a window. It stops on elevation or an unknown privilege state. Local commands check window, origin and mode. The browser demo uses sample data.
- **Quarantine design.** The executor checks NTFS volume, 128-bit file identity, parent directories and vault permissions. Isolation and restore use the same validated handle for the move on the same volume. Hard links, junctions, cloud placeholders and identity changes block the operation.
- **Registry design.** Back up one allowed value with its original type, bytes, user and registry view before any change. Protect sensitive backups with DPAPI. Reject rollback if the current value has changed since the operation.

Development builds default to read-only. Release builds can back up and disable eligible user Run values, shortcuts and low-privilege logon tasks and conditionally restore them. Machine and system items stay read-only. Uninstall through Windows Settings → Apps → Installed apps. Use `--readonly` for this launch. Leaving a read-only preference requires native confirmation and a restart. Release requires guest acceptance of the same commit.

## Build from source

Use Windows 11 x64, stable Rust with the MSVC toolchain, Visual Studio C++ Build Tools and Windows SDK, Node.js 24 with npm, Python 3.11+ and WebView2. From the repository root in PowerShell:

```powershell
git config core.hooksPath .githooks
npm --prefix ui ci
npm --prefix ui run build
cargo build --release --locked -p kleno-app --no-default-features --features full-write,custom-protocol
```

The portable binary is `target/release/Kleno.exe`. To package it for the current user:

```powershell
Push-Location apps/kleno
npm exec --yes --package=@tauri-apps/cli@2.13.1 -- tauri bundle --bundles nsis
Pop-Location
```

Find the installer under `target/release/bundle/nsis/`. For a browser demo run `npm --prefix ui run dev` and open `http://127.0.0.1:1420`. Follow [the contributor guide](CONTRIBUTING.md) for tests and [the engineering boundaries](BOUNDARIES.md) for code ownership.

## License and credits

Kleno is licensed under [GPL-3.0-or-later](LICENSE). See [third-party notices and acknowledgments](THIRD_PARTY_NOTICES.md) for dependencies, license texts and design references including BleachBit and BCUninstaller.
