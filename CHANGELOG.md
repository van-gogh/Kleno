# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Preview labels describe the development milestones. Publication dates will be recorded when tagged.

## [Unreleased]

### Fixed

- Ordinary drafts and backend selection now reject high-risk candidates even when callers bypass the UI. A separate confirmation binds one candidate to the current scan and plan version. Protected and read-only items remain ineligible.

### Added

- Windows CI, including isolated NTFS and temporary HKCU regression tests.
- Read-only portable and per-user NSIS packaging with SHA-256 checksums.
- English and Chinese guides, reporting policy and contribution templates.

### Planned for v0.2.0

- Validate recovery after interruption, stale identity handling and per-value rollback on disposable Windows machines.
- Review the separate high-risk confirmation flow and native privilege boundary before considering any write release. No activation date is committed.

## [1.0.0]

- Added same-volume quarantine, batch restore, confirmed purge and conditional startup rollback for eligible current-user items.
- Added settings, protected paths and apps, audit history, native selection and read-only controls.
- Machine actions stay locked. Use Windows Settings for interactive uninstall.
- Release requires matching Windows checks and six isolated standard-user guest cases.

## [0.1.0-preview]

### Added

- Read-only Windows 11 x64 architecture preview with cleanup candidates, application and leftover review, a disk treemap, system monitoring and startup inspection.
- Eight read commands, local WebView2 content, empty initial selection and browser demo data.
- Isolated execution prototypes for NTFS quarantine and registry backup. Production operations remain locked.
