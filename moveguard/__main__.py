import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .core import scan, format_report


def gui():
    from .gui import run
    import tkinter
    try:
        run()
    except tkinter.TclError as error:
        raise RuntimeError(str(error)) from error

def main(argv=None):
    parser = argparse.ArgumentParser(description="Find references before moving or deleting a folder. Read-only.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--gui", action="store_true", help="open native Tk interface")
    parser.add_argument("folder", nargs="?", type=Path, help="existing target directory")
    parser.add_argument("--scope", type=Path, action="append", default=[], help="directory to scan (repeatable)")
    parser.add_argument("--json", action="store_true", help="print structured evidence")
    parser.add_argument("--max-files", type=int, default=50_000, help="maximum directory entries visited")
    parser.add_argument("--max-bytes", type=int, default=1_048_576, help="maximum bytes read per file")
    args = parser.parse_args(argv)
    if args.gui:
        try:
            gui()
        except (ImportError, RuntimeError) as error:
            parser.exit(2, f"GUI unavailable: {error}\n")
        return 0
    if not args.folder or not args.scope:
        parser.error("folder and at least one --scope are required (or use --gui)")
    try:
        report = scan(args.folder, args.scope, max_file_bytes=args.max_bytes, max_files=args.max_files)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Error: {error}\n")
    print(json.dumps(report.as_dict(), ensure_ascii=True, indent=2) if args.json else format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
