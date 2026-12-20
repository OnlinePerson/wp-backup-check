import gzip
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

CLI = Path(__file__).resolve().parents[1] / "wp_backup_check.py"
FIXTURE = {
    "bundle/site/wp-load.php": b"<?php",
    "bundle/site/wp-config.php": b"<?php",
    "bundle/site/wp-admin/admin.php": b"<?php",
    "bundle/site/wp-includes/version.php": b"<?php",
    "bundle/site/wp-content/uploads/demo.txt": b"synthetic file",
    "bundle/database.sql": b"SELECT 1;",
}

class TestCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def cli(self, file, *flags):
        p = subprocess.run([sys.executable, str(CLI), str(file), "--json", *flags],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(p.stderr, "")
        return p.returncode, json.loads(p.stdout)

    def make_zip(self, entries):
        path = self.root / "backup.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, value in entries.items():
                archive.writestr(name, value)
        return path

    def make_tar(self, mode="w:gz"):
        path = self.root / ("backup.tar.gz" if mode == "w:gz" else "backup.tar")
        with tarfile.open(path, mode) as archive:
            for name, value in FIXTURE.items():
                member = tarfile.TarInfo(name)
                member.size = len(value)
                archive.addfile(member, io.BytesIO(value))
        return path

    def test_complete_zip_no_extraction(self):
        result, report = self.cli(self.make_zip(FIXTURE))
        self.assertEqual(result, 0)
        self.assertEqual(report["status"], "checks_passed")
        self.assertEqual(report["wordpress_roots"], [{"root": "bundle/site", "missing": []}])
        self.assertEqual(list(self.root.iterdir()), [self.root / "backup.zip"])

    def test_complete_tar_gzip(self):
        self.assertEqual(self.cli(self.make_tar())[0], 0)

    def test_complete_plain_tar(self):
        self.assertEqual(self.cli(self.make_tar("w"))[0], 0)

    def test_missing_database(self):
        path = self.make_zip({k: v for k, v in FIXTURE.items() if not k.endswith(".sql")})
        code, report = self.cli(path)
        self.assertEqual(code, 1)
        self.assertEqual(report["sql_dumps"], 0)

    def test_bad_zip_crc(self):
        path = self.make_zip(FIXTURE)
        path.write_bytes(path.read_bytes().replace(b"synthetic file", b"alternate file", 1))
        self.assertEqual(self.cli(path)[0], 2)

    def test_bad_gzip_trailer(self):
        path = self.make_tar()
        data = bytearray(path.read_bytes())
        data[-8] ^= 1
        path.write_bytes(data)
        self.assertEqual(self.cli(path)[0], 2)

    def test_tar_end_markers_missing(self):
        path = self.make_tar("w")
        data = path.read_bytes()
        path.write_bytes(data[:6 * 1024])
        self.assertEqual(self.cli(path)[0], 2)

    def test_reject_unsafe_name(self):
        self.assertEqual(self.cli(self.make_zip({"../x": b"synthetic"}))[0], 2)

    def test_enforce_scan_budget(self):
        self.assertEqual(self.cli(self.make_zip({"big": b"x" * (1024**2 + 1)}),
                                  "--max-mib", "1")[0], 2)

if __name__ == "__main__":
    unittest.main()
