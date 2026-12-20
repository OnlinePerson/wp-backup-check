#!/usr/bin/env python3
"""Read-only structural checks of WordPress backup archives."""
import argparse
import gzip
import json
import os
import re
import stat
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path

CHUNK = 64 * 1024
MAX_ENTRIES = 100_000
CORE = {"wp-load.php", "wp-admin/admin.php", "wp-includes/version.php"}

class StopCheck(Exception):
    pass

def path_parts(name):
    if (len(name) > 4096 or name.startswith("/") or "\\" in name
            or re.match(r"^[A-Za-z]:", name)
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise StopCheck("Unsafe archive path")
    bits = tuple(p for p in name.split("/") if p not in ("", "."))
    if ".." in bits:
        raise StopCheck("Unsafe archive path")
    return bits

class Budget:
    def __init__(self, limit):
        self.left = limit

    def consume(self, size):
        self.left -= size
        if self.left < 0:
            raise StopCheck("Uncompressed scan limit exceeded")

    def read_stream(self, stream):
        size = 0
        while data := stream.read(CHUNK):
            self.consume(len(data))
            size += len(data)
        return size

class BoundedReader:
    def __init__(self, source, budget):
        self.source = source
        self.budget = budget

    def read(self, size):
        if not 0 <= size <= 1024 * 1024:
            raise StopCheck("Oversized tar metadata")
        data = self.source.read(min(size, max(0, self.budget.left) + 1))
        self.budget.consume(len(data))
        return data

def scan_zip(raw, budget, add):
    # Limit the central directory before zipfile opens it. Reject multi-disk
    # archives by delegating full parsing and validation to zipfile.
    directory = zipfile._EndRecData(raw)
    if directory is not None and directory[zipfile._ECD_SIZE] > 32 * 1024**2:
        raise StopCheck("ZIP directory exceeds the 32 MiB metadata limit")
    with zipfile.ZipFile(raw) as z:
        for i, entry in enumerate(z.infolist(), 1):
            if i > MAX_ENTRIES:
                raise StopCheck("Archive exceeds the entry limit")
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise StopCheck("Archive contains links or special files")
            if entry.flag_bits & 1:
                raise StopCheck("Encrypted ZIP is not supported")
            is_dir = entry.is_dir() or mode == stat.S_IFDIR
            add(entry.orig_filename, is_dir, entry.file_size)
            if is_dir and entry.file_size:
                raise StopCheck("Directory entry contains unexpected data")
            if entry.file_size > budget.left:
                raise StopCheck("Uncompressed scan limit exceeded")
            with z.open(entry) as stream:
                if budget.read_stream(stream) != entry.file_size:
                    raise StopCheck("ZIP member size mismatch")
    return "ZIP: member sizes and CRC verified by reading entries"

class CheckedTarInfo(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:
            archive.saw_tar_end = True
            raise

def scan_tar(raw, budget, add, compressed):
    if compressed:
        with gzip.GzipFile(fileobj=raw) as stream:
            return scan_tar_stream(stream, budget, add, True)
    return scan_tar_stream(raw, budget, add, False)

def scan_tar_stream(raw, budget, add, compressed):
    reader = BoundedReader(raw, budget)
    with tarfile.open(fileobj=reader, mode="r|", bufsize=CHUNK,
                      ignore_zeros=False, errorlevel=2, tarinfo=CheckedTarInfo) as t:
        for i, entry in enumerate(t, 1):
            if i > MAX_ENTRIES:
                raise StopCheck("Archive exceeds the entry limit")
            if not (entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE) or entry.isdir()) or entry.sparse is not None:
                raise StopCheck("Archive contains links, sparse or special files")
            add(entry.name, entry.isdir(), entry.size)
            if entry.isdir() and entry.size:
                raise StopCheck("Directory entry contains unexpected data")
            if not entry.isdir():
                with t.extractfile(entry) as stream:
                    remaining = entry.size
                    while remaining:
                        data = stream.read(min(CHUNK, remaining))
                        if not data:
                            raise StopCheck("Truncated TAR member")
                        remaining -= len(data)
        # tarfile treats some malformed headers after a valid record as EOF.
        # Check the two standard zero end blocks using its forward stream,
        # then reject any non-zero trailing bytes and verify gzip's trailer.
        if (not getattr(t, "saw_tar_end", False)
                or t.fileobj.read(512) != b"\0" * 512):
            raise StopCheck("Missing TAR end markers or invalid member header")
        while data := t.fileobj.read(CHUNK):
            if any(data):
                raise StopCheck("Unexpected data after TAR end markers")
    return ("TAR.GZ: member sizes and gzip CRC verified" if compressed
            else "TAR: headers and sizes checked; format has no file-content CRC")

def inspect(path, limit):
    files, seen = {}, set()
    def add(name, directory, size):
        parts = path_parts(name)
        if not parts:
            if directory:
                return
            raise StopCheck("Archive contains an unnamed file")
        if parts in seen:
            raise StopCheck("Duplicate archive path")
        seen.add(parts)
        if not directory:
            files[parts] = size

    budget = Budget(limit)
    name = path.name.lower()
    with path.open("rb") as raw:
        if not stat.S_ISREG(os.fstat(raw.fileno()).st_mode):
            raise StopCheck("Input must be a regular file")
        if name.endswith(".zip"):
            integrity = scan_zip(raw, budget, add)
        elif name.endswith((".tar.gz", ".tgz", ".tar")):
            integrity = scan_tar(raw, budget, add, not name.endswith(".tar"))
        else:
            raise StopCheck("Supported formats: .zip, .tar.gz, .tgz, .tar")

    # Collect content directories in one pass so many candidate roots cannot
    # turn the archive scan into a quadratic comparison.
    covered = set()
    databases = set()
    for parts, size in files.items():
        if not size:
            continue
        if "wp-content" in parts[:-1]:
            covered.add(parts[:parts.index("wp-content")])
        if parts[-1].lower().endswith((".sql", ".sql.gz")):
            databases.add(parts)
    roots = sorted(p[:-1] for p in files if p[-1] == "wp-load.php")
    warnings = []
    matches = []
    if not roots:
        warnings.append("WordPress root not found (missing wp-load.php)")
    if len(roots) > 1:
        warnings.append("Multiple WordPress roots found; review each separately")
    if len(databases) != 1:
        warnings.append("Expected one non-empty SQL dump; found %d" % len(databases))
    for root in roots:
        missing = [item for item in sorted(CORE | {"wp-config.php"})
                   if not files.get(root + tuple(item.split("/")), 0)]
        if root not in covered:
            missing.append("non-empty wp-content")
        # A dump can be a sibling of the site folder (a common wrapper layout).
        context = root[:-1] if root else ()
        if (len(roots) == 1 and len(databases) == 1
                and next(iter(databases))[:len(context)] != context):
            missing.append("SQL dump under the site folder or its parent")
        if missing:
            warnings.append("Missing or empty markers: " + ", ".join(missing))
        matches.append({"root": "/".join(root) or ".", "missing": missing})
    return {"status": "incomplete" if warnings else "checks_passed",
            "integrity": integrity, "files": len(files), "sql_dumps": len(databases),
            "wordpress_roots": matches, "warnings": warnings,
            "note": "Archive checks only: SQL was not imported and WordPress was not restored."}

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--max-mib", type=int, default=2048,
                        help="maximum uncompressed scan size in MiB (default: 2048)")
    args = parser.parse_args(argv)
    if not 1 <= args.max_mib <= 65536:
        parser.error("--max-mib must be between 1 and 65536")
    try:
        # Refuse non-regular input before opening it (e.g. a named pipe).
        if not args.archive.is_file():
            raise StopCheck("Input must be an existing regular file")
        report = inspect(args.archive, args.max_mib * 1024**2)
    except StopCheck as exc:
        report = {"status": "error", "error": str(exc)}
    except (OSError, EOFError, ValueError, UnicodeError, RuntimeError,
            tarfile.TarError, zipfile.BadZipFile, zlib.error):
        report = {"status": "error", "error": "Archive unreadable, malformed, or unsupported"}
    if args.json:
        print(json.dumps(report, ensure_ascii=True))
    elif report["status"] == "error":
        print(f"Error: {report['error']}", file=sys.stderr)
    else:
        print(f"{report['status']}: {report['integrity']}")
        print(f"Files: {report['files']}; SQL dumps: {report['sql_dumps']}")
        for warning in report["warnings"]:
            print(f"Warning: {warning}")
        print(report["note"])
    return {"checks_passed": 0, "incomplete": 1, "error": 2}[report["status"]]

if __name__ == "__main__":
    sys.exit(main())

