"""Bounded, local-only evidence scan. Never executes inspected content."""
from __future__ import annotations

import json
import os
import re
import stat
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterator
from urllib.parse import unquote, urlsplit

MAX_FILE_BYTES = 1_048_576
MAX_FILES = 50_000
SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", ".venv", "venv", "__pycache__", "target", ".gradle"}
CONFIG_NAMES = {"makefile", "dockerfile", "cmakelists.txt", "gradlew", "gemfile", "rakefile"}
CONFIG_EXT = {
    ".json", ".jsonc", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf",
    ".toml", ".properties", ".env.example", ".sln", ".slnx", ".csproj", ".vcxproj",
    ".fsproj", ".props", ".targets", ".gradle", ".kts", ".cmake", ".iml", ".code-workspace",
    ".url", ".desktop", ".service", ".ps1", ".bat", ".cmd", ".sh", ".py", ".js", ".ts",
    ".c", ".h", ".cpp", ".hpp", ".rs", ".java", ".go", ".rb", ".lua", ".gd", ".godot",
    ".tscn", ".tres", ".md", ".txt"
}
# Shell Link flags and records follow MS-SHLLINK. No COM object activation.
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
QUOTED = re.compile(r'"([^"\r\n]+)"|\'([^\'\r\n]+)\'')
BARE = re.compile(r'(?<![\w/\\])(?:[A-Za-z]:[\\/]|\.{1,2}[\\/]|/|\\\\|file://)[^\s"\'<>|;,]+')

@dataclass(frozen=True)
class Finding:
    source: str
    kind: str
    line: int | None
    target: str

@dataclass
class Report:
    folder: str
    scopes: list[str]
    findings: list[Finding] = field(default_factory=list)
    examined: int = 0
    skipped_large: int = 0
    skipped_unreadable: int = 0
    skipped_excluded: int = 0
    truncated: bool = False
    cancelled: bool = False

    def as_dict(self) -> dict:
        return asdict(self)


def normalized(path: str | os.PathLike) -> str:
    return os.path.normcase(os.path.abspath(os.path.normpath(os.fspath(path))))


def inside(path: str, folder: str) -> bool:
    try:
        return os.path.commonpath((normalized(path), normalized(folder))) == normalized(folder)
    except ValueError:
        return False


def safe_candidate(value: str, base: Path) -> str | None:
    value = value.strip().rstrip(')]}:')
    if not value or len(value) > 32767 or any(c in value for c in ('\x00', '\n', '\r')):
        return None
    if value.startswith("file://"):
        try:
            url = urlsplit(value)
            if url.netloc not in ("", "localhost"):
                return None  # do not cause network lookup
            value = unquote(url.path)
            if os.name == "nt" and re.match(r"^/[A-Za-z]:/", value):
                value = value[1:]
        except ValueError:
            return None
    if value.startswith(("\\\\", "//")):  # no network paths
        return None
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        return None
    if os.name != "nt" and re.match(r"^[A-Za-z]:", value):
        return None
    if os.name == "nt":
        value = value.replace("/", "\\")
    else:
        value = value.replace("\\", "/")
    # Avoid interpreting every plain token as a file reference.
    if not os.path.isabs(value) and not re.search(r"[/\\]", value):
        return None
    if "%" in value or "$" in value or "${" in value:
        return None  # do not expand environment variables
    return normalized(os.path.join(base, value))


def text_decode(data: bytes) -> str | None:
    try:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            return data.decode("utf-16")
        if b"\x00" in data:
            return None
        return data.decode("utf-8-sig")
    except UnicodeError:
        return None


def text_candidates(text: str, suffix: str) -> Iterator[tuple[int | None, str]]:
    def walk_json(value: object, depth: int = 0) -> Iterator[str]:
        if depth > 64:
            return
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            for item in value:
                yield from walk_json(item, depth + 1)
        elif isinstance(value, dict):
            for item in value.values():
                yield from walk_json(item, depth + 1)

    if suffix in {".json", ".code-workspace"}:
        try:
            data = json.loads(text)
            for value in walk_json(data):
                yield None, value
        except (ValueError, RecursionError):
            pass
    for line, content in enumerate(text.splitlines(), 1):
        for match in QUOTED.finditer(content):
            yield line, match.group(1) or match.group(2)
        for match in BARE.finditer(content):
            yield line, match.group()
        # Unquoted key=value path with spaces. Limit scope to simple assignment.
        if "=" in content:
            candidate = content.split("=", 1)[1].strip()
            if candidate and candidate[0] not in '"\'':
                yield line, candidate


def _u16(data: bytes, pos: int) -> int:
    return struct.unpack_from("<H", data, pos)[0]


def _u32(data: bytes, pos: int) -> int:
    return struct.unpack_from("<I", data, pos)[0]


def _stringz(data: bytes, start: int, wide: bool = False) -> str:
    if start <= 0 or start >= len(data):
        return ""
    if wide:
        end = next((p for p in range(start, len(data) - 1, 2) if data[p:p+2] == b"\0\0"), len(data))
        return data[start:end].decode("utf-16le", "replace")
    end = data.find(b"\0", start)
    if end == -1:
        end = len(data)
    return data[start:end].decode("mbcs" if os.name == "nt" else "cp1252", "replace")


def shortcut_candidates(data: bytes) -> list[tuple[str, str]]:
    """Extract local LinkInfo paths and StringData paths without activating a shortcut."""
    result = []
    try:
        if len(data) < 76 or _u32(data, 0) != 76 or data[4:20] != LNK_CLSID:
            return []
        flags = _u32(data, 20)
        pos = 76
        if flags & 1:
            pos += 2 + _u16(data, pos)
        if flags & 2:
            size = _u32(data, pos)
            if size < 28 or pos + size > len(data):
                return []
            info = data[pos:pos + size]
            header = _u32(info, 4)
            if not 28 <= header <= len(info):
                return []
            if _u32(info, 8) & 1:
                local = _stringz(info, _u32(info, 16))
                suffix = _stringz(info, _u32(info, 24))
                if header >= 36:
                    local = _stringz(info, _u32(info, 28), True) or local
                    suffix = _stringz(info, _u32(info, 32), True) or suffix
                if local:
                    result.append(("shortcut-target", local))
                    if suffix and not local.rstrip("/\\").casefold().endswith(suffix.lstrip("/\\").casefold()):
                        result.append(("shortcut-target", local.rstrip("/\\") + "\\" + suffix.lstrip("/\\")))
            pos += size
        for bit, kind in [(2, None), (3, "shortcut-relative"), (4, "shortcut-working-dir"), (5, None), (6, "shortcut-icon")]:
            if flags & (1 << bit):
                count = _u16(data, pos)
                pos += 2
                wide = bool(flags & 128)
                end = pos + count * (2 if wide else 1)
                if end > len(data):
                    return result
                value = data[pos:end].decode("utf-16le" if wide else ("mbcs" if os.name == "nt" else "cp1252"), "replace")
                pos = end
                if kind and value:
                    result.append((kind, value))
    except (struct.error, UnicodeError, IndexError):
        return result
    return result


def eligible(path: Path) -> bool:
    name = path.name.lower()
    # Do not scan common secret-bearing filenames, even where an extension matches.
    if name.startswith(".env") or name in {"credentials.json", "secrets.json", "token.json"}:
        return name == ".env.example"
    if name.startswith("id_") or "private_key" in name:
        return False
    return name in CONFIG_NAMES or path.suffix.lower() in CONFIG_EXT or path.suffix.lower() == ".lnk"


def scan(folder: Path, scopes: list[Path], *, max_file_bytes: int = MAX_FILE_BYTES,
         max_files: int = MAX_FILES, cancelled: Callable[[], bool] | None = None,
         progress: Callable[[int], None] | None = None) -> Report:
    if not 1 <= max_files <= 1_000_000 or not 1 <= max_file_bytes <= 16 * MAX_FILE_BYTES:
        raise ValueError("scan bounds out of range")
    if folder.is_symlink() or not folder.is_dir() or getattr(folder.lstat(), "st_file_attributes", 0) & 0x400:
        raise ValueError("target must be an existing real directory, not a symlink")
    target = normalized(folder)
    scope_names = [normalized(p) for p in scopes]
    if not scope_names:
        raise ValueError("choose at least one scan root")
    for scope in scopes:
        if scope.is_symlink() or not scope.is_dir() or getattr(scope.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError(f"scan root is not a real directory: {scope}")
        if inside(str(scope), target):
            raise ValueError("scan root may not be inside the target folder")
    report = Report(target, scope_names)
    seen: set[str] = set()
    findings: dict[tuple[str, str, str], Finding] = {}
    visited = 0

    def record(path: Path, kind: str, candidate: str, line: int | None = None) -> None:
        if inside(candidate, target):
            key = (str(path), kind, candidate)
            # Prefer a known line over a structural JSON result with no line.
            if key not in findings or (findings[key].line is None and line is not None):
                findings[key] = Finding(str(path), kind, line, candidate)

    for scope in scope_names:
        stack = [Path(scope)]
        while stack and not report.truncated and not report.cancelled:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        if cancelled is not None and cancelled():
                            report.cancelled = True
                            break
                        path = Path(entry.path)
                        identity = normalized(path)
                        if identity in seen:
                            continue
                        seen.add(identity)
                        visited += 1
                        if progress is not None and visited % 100 == 0:
                            progress(visited)
                        if visited > max_files:
                            report.truncated = True
                            break
                        try:
                            info = entry.stat(follow_symlinks=False)
                            # Symlinks and Windows reparse points are evidence, not traversed.
                            is_reparse = bool(getattr(info, 'st_file_attributes', 0) & 0x400)
                            if entry.is_symlink() or is_reparse:
                                try:
                                    link = os.readlink(path)
                                    if link.startswith("\\\\?\\"):
                                        link = link[4:]
                                    linked = safe_candidate(link if os.path.isabs(link) else os.path.join(".", link), path.parent)
                                    if linked:
                                        record(path, "symlink/reparse", linked)
                                except OSError:
                                    report.skipped_unreadable += 1
                                continue
                            if inside(identity, target):
                                report.skipped_excluded += 1
                                continue
                            if stat.S_ISDIR(info.st_mode):
                                if path.name.casefold() in SKIP_DIRS:
                                    report.skipped_excluded += 1
                                else:
                                    stack.append(path)
                                continue
                            if not stat.S_ISREG(info.st_mode) or not eligible(path):
                                continue
                            if info.st_size > max_file_bytes:
                                report.skipped_large += 1
                                continue
                            with path.open("rb") as stream:
                                data = stream.read(max_file_bytes + 1)
                            if len(data) > max_file_bytes:
                                report.skipped_large += 1
                                continue
                            report.examined += 1
                            if path.suffix.lower() == ".lnk":
                                for kind, value in shortcut_candidates(data):
                                    if kind == "shortcut-relative" and not os.path.isabs(value):
                                        value = os.path.join(".", value)
                                    candidate = safe_candidate(value, path.parent)
                                    if candidate:
                                        record(path, kind, candidate)
                            else:
                                content = text_decode(data)
                                if content is None:
                                    report.skipped_unreadable += 1
                                    continue
                                for line, value in text_candidates(content, path.suffix.lower()):
                                    candidate = safe_candidate(value, path.parent)
                                    if candidate:
                                        record(path, "text-path", candidate, line)
                        except (OSError, ValueError):
                            report.skipped_unreadable += 1
            except OSError:
                report.skipped_unreadable += 1
        if report.truncated or report.cancelled:
            break
    report.findings = sorted(findings.values(), key=lambda f: (f.source.casefold(), f.kind, f.target.casefold()))
    return report


def format_report(report: Report) -> str:
    lines = [f"Target: {report.folder}", f"Evidence: {len(report.findings)} reference(s)"]
    for found in report.findings:
        source = found.source + (f":{found.line}" if found.line is not None else "")
        lines.append(f"[{found.kind}] {source}\n  -> {found.target}")
    lines.append(f"Examined {report.examined}; oversized {report.skipped_large}; unreadable/unsupported {report.skipped_unreadable}; excluded {report.skipped_excluded}.")
    if report.truncated:
        lines.append("WARNING: scan limit reached; results incomplete.")
    if report.cancelled:
        lines.append("WARNING: scan cancelled; results incomplete.")
    lines.append("Evidence only. Zero references does not prove a move or deletion is safe.")
    return "\n".join(lines)
