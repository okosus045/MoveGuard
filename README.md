# MoveGuard 0.2.0
Native Rust migration of local static reference evidence before moving/deleting a folder. Read-only; no Python, shortcut activation, script execution, file changes or network.

[Русский README](README.ru.md)

    cargo build --release --features gui
    cargo run --features gui -- --gui
    cargo run -- ./Assets --scope ./Projects --scope ./Desktop
    cargo run -- ./Assets --scope ./Projects --json
    cargo run -- ./Assets --scope ./Projects --include-local-paths --output report.json
    cargo test --all-features --locked

Run moveguard.exe --gui after Windows release build. Native egui window accepts explicit target and local scan roots (one path per line), cancellable worker, progress, filterable evidence and exclusive new-file JSON export. Default report uses scope-N relative sources and paths relative to target; no absolute root names. Explicit include-local-paths reveals local paths (recognized sensitive components still masked). Review all report paths before sharing.

Evidence: local symbolic link or reparse destination metadata when retrievable, Windows Shell Link local LinkInfo/relative/working directory/icon records, bounded UTF-8/UTF-16 text, JSON string values, quoted/bare/assignment static paths. Shell links parsed as bytes, no COM or executable activation. Relative paths interpreted from containing file, local file URLs only; nonlocal URI/UNC/environment/dynamic paths are ignored. Lexical normalization, not dereferencing referenced destinations. Target subtree excluded. Common dependency/cache and sensitive filename/directory patterns skipped before content reads. Some ordinary relative names may still be private.

Defaults: 50,000 unique directory entries, 1 MiB per file, 128 MiB attempted text/binary shortcut reads, 20,000 retained findings; CLI entry/per-file limit adjustable within caps 1,000,000 entries/16 MiB. Depth 64, at most 32 roots. Hardlinks, offline placeholders and nonregular files are not content-read; links not traversed. Windows UNC refused; metadata checked before/after. Truncated/cancelled/unsupported results may be incomplete. No root outside explicit scopes is scanned. Output is exclusively created; a failed write may leave a new partial report.

Static references can be examples or comments. No match does not prove a move or deletion safe. Registry, services, tasks, runtime paths, open handles, dynamic references, unsupported binary formats and shortcut structures are not comprehensively audited. No guarantee against concurrent hostile directory changes; keep backups and use stable trusted local folders. CLI exit 0 for produced report, 2 input/error. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](MoveGuard-0.2.0-native-source.zip)
