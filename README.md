# MoveGuard

**Preview 0.1.0** — [Download the complete source tree (ZIP)](MoveGuard-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


**Know what might break before moving or deleting a folder.** MoveGuard performs a bounded, local, read-only reference scan. It lists evidence from other folders pointing at your chosen target, without executing scripts or opening shortcuts.

[Русский README](README.ru.md)

## Run

Requires Python 3.10+; no third-party packages. Tkinter is needed only for the optional native UI.

```powershell
python -m moveguard --gui
python -m moveguard "D:\\Assets" --scope "D:\\Projects" --scope "C:\\Example\\Desktop"
python -m moveguard "D:\\Assets" --scope "D:\\" --json
```

On Linux/macOS, substitute local paths. The native GUI offers folder pickers, a cancellable background scan, live progress, a filterable evidence table, copyable paths, and an explicit JSON export. On Windows with Python/Tkinter associated with .pyw, double-click launch.pyw. Select only directories you are comfortable scanning. Run from this repository's directory. Nothing is relocated, deleted, uploaded, or altered.

## Evidence

- Local symbolic links and Windows reparse points where their destination can be retrieved.
- Windows Shell Link (.lnk) local path, relative target, working directory and icon path from supported binary records. No activation.
- Absolute and path-like relative references in selected text/source/project configuration formats (including JSON, CMake, Visual Studio, Gradle and Godot).
- The report lists each evidence source, matched target, type and line number where available. Print JSON for integration.

The scan skips the target subtree (its internal files travel together), common dependency/cache directories, common secret filenames, nonregular files, oversized files (default 1 MiB) and directory entries beyond 50,000. It does not recursively follow symbolic links/reparse points. It reads files only from explicitly selected roots. Report contents include local paths, so review them before sharing.

### Limitations

This is **evidence, not a proof of safety**. A plain-text match might be an example or comment, not an actual runtime dependency. A move can affect references the scan cannot see. No match does not mean safe to delete. Binary project formats, registry, services, scheduled tasks, open handles, network paths, env-variable and dynamically constructed paths, scripts' custom resolution rules, and unsupported shortcut structures are not exhaustively audited. Relative paths are interpreted from the containing file, not a running application's working directory. Some encodings besides UTF-8/UTF-16 are unsupported. No elevated permissions or network access are requested; denied and unreadable files cannot be checked. External paths may change between the scan and any action, so do not scan untrusted changing trees and always keep a backup.

## Tests

```sh
python -m unittest discover -s tests -v
```

Tested in Linux with generated synthetic folders and a binary Unicode Shell Link fixture: reference boundaries, nested target exclusion, JSON paths, links, UTF-16, scan limits, cancellation, progress, CLI, and malformed shortcut parsing. Native Windows/Tk GUI behavior has not been validated in a real Windows session yet.

MIT license.

**Windows UI QA:** native Tk 9.0 window creation and hidden geometry checks passed after a layout adjustment (868×783 → 868×659 natural requested size). Visible layout has not yet been inspected.
