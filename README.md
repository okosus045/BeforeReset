# BeforeReset 0.2.0
Native Rust migration of a read-only backup checksum audit. Verify already copied source/backup folder pairs before considering a reset. No Python, erase/copy/reset/repair/upload action, network or background monitoring.

[Русский README](README.ru.md)

    cargo build --release --features gui
    cargo run --features gui -- gui
    cargo run -- audit --pair ./Documents /media/backup/Documents --pair ./Pictures /media/backup/Pictures --report audit.json
    cargo run -- snapshot --source ./Documents --output documents.manifest.json
    cargo run -- verify --manifest documents.manifest.json --backup /media/backup/Documents
    cargo run -- checklist
    cargo test --all-features --locked

Run beforereset.exe gui from a Windows release build. Native egui window offers 1–16 pairs, source snapshot and manifest verification, background scan/progress/cancel, pair/status filters, explicit new report or selected-pair manifest export and self-attested manual checklist. No reset button. Keep reports outside audited folders.

SHA-256 streamed in 1 MiB blocks for selected ordinary source files and corresponding exact relative backup files. Backup-only contents are not read. Missing, mismatched, unreadable/uncertain, excluded and extra evidence kept distinct. Symlink/junction/reparse, detected Windows offline/cloud placeholders, separate Unix mounted filesystems and non-Unicode/unsafe paths not traversed or read. File metadata and descriptor identity checked before/after; traversed directories and observed source files checked again after destination scan. Same file identity (e.g. hardlink) is uncertain, not independent backup. Same-volume warning when detectable; separate volumes still may share a physical drive. On manifest verification source-device independence and current source state unknown.

Known credential/browser profile names, provider-token-shaped names and key extensions excluded before opening. Heuristic only, not comprehensive secret detection. Those report path components are masked; snapshot substitutes unique relative placeholders for known sensitive names. A saved excluded placeholder may not match the later observed backup name, so it remains unverified. Imported manifest details replaced by fixed descriptions; unsafe/duplicate paths rejected and hashed sensitive paths downgraded. Only the selected backup is enumerated: manifest paths are never used as filesystem destinations.

Bounds: 200,000 entries, depth 64, 64 GiB per hashed file, 512 GiB attempted bytes per scan, 128 MiB manifest/report JSON. Limits produce uncertainty, never verification. New-only streamed output outside audited folders; failed export can leave a newly-created partial file, never auto-deleted. Relative names and hashes can still identify data; review before sharing. Not an atomic snapshot, hardened adversarial filesystem sandbox or successful application restore proof. Close writing apps, copy to independent physical storage and test restored samples; no reset readiness guarantee. Empty folders, metadata, ACL, ADS and app database consistency not verified.

CLI: 0 all source file entries verified or complete snapshot written, 1 incomplete, 2 invalid input/error. No guarantee that it is safe to reset. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](BeforeReset-0.2.0-native-source.zip)
