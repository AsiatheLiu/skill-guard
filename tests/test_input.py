import io
from pathlib import Path
import stat
import struct
import tempfile
from types import SimpleNamespace
from unittest import TestCase, main
from unittest.mock import patch
import warnings
import zipfile

import safe_input
from safe_input import read_source


DOC = b"---\nname: demo\ndescription: Demo.\n---\nHello\n"


def archive(*entries, zipped=False):
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED if zipped else zipfile.ZIP_STORED) as f:
            f.comment = b"abc" * 12
            for name, data in entries:
                f.writestr(name, data)
    return buf.getvalue()


class InputTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        (self.dir / "SKILL.md").write_bytes(DOC)

    def rejected(self, *args):
        with self.assertRaises(ValueError) as caught:
            read_source(*args)
        self.assertNotIn("bad-marker", str(caught.exception))

    def test_directory(self):
        (self.dir / "零").mkdir()
        (self.dir / "零/甲.md").write_bytes(b"1")
        (self.dir / ".hidden").write_bytes(b"2")
        expect = {"SKILL.md": DOC, "零/甲.md": b"1", ".hidden": b"2"}
        self.assertEqual(read_source(self.dir), expect)
        self.assertEqual(read_source(self.dir.parent, self.dir.name), expect)
        self.assertEqual(read_source(self.dir / "SKILL.md"), {"SKILL.md": DOC})
        self.rejected(self.dir, "零")
        self.rejected(self.dir / ".hidden")
        self.rejected(self.dir / "bad-marker")

    def test_link_metadata(self):
        # Simulate denied link types even on hosts without link privileges.
        real_lstat = Path.lstat
        member = self.dir / "SKILL.md"
        for target, mode, attr, count in [(member, stat.S_IFREG, 0, 2),
                                          (self.dir, stat.S_IFLNK, 0, 1),
                                          (self.dir, stat.S_IFDIR, 0x400, 1)]:
            def fake_lstat(path):
                if path == target:
                    return SimpleNamespace(st_mode=mode, st_file_attributes=attr, st_nlink=count)
                return real_lstat(path)
            with patch.object(Path, "lstat", fake_lstat), patch.object(safe_input, "_read") as reader:
                with self.assertRaisesRegex(ValueError, "链接"):
                    read_source(member)
                reader.assert_not_called()

    def test_network_paths(self):
        with patch.object(Path, "lstat", side_effect=AssertionError("touched filesystem")) as check:
            self.rejected(Path("//bad-marker/share/name"))
            self.rejected(Path(r"\\bad-marker\share\file.zip"))
            self.rejected(Path(r"\\?\C:\bad-marker.zip"))
            check.assert_not_called()

    def test_plain_zip(self):
        for zipped in (False, True):
            for ext in (".zip", ".skill", ".ZIP"):
                path = self.dir / ("hello" + ext)
                raw = archive(("SKILL.md", DOC), ("notes/", b""), ("notes/示例.md", b"d"), zipped=zipped)
                path.write_bytes(raw)
                expect = {"SKILL.md": DOC, "notes/示例.md": b"d"}
                self.assertEqual(read_source(path), expect)
                self.assertEqual(read_source(raw), expect)
                self.assertFalse((self.dir / "notes").exists())

    def test_wrapped_archive(self):
        raw = archive(("owner-repo/", b""), ("owner-repo/SKILL.md", DOC))
        self.assertEqual(read_source(raw), {"SKILL.md": DOC})
        raw = archive(("repo-sha/README", b"ignore"), ("repo-sha/pkg/assets/X.md", b"two"),
                      ("repo-sha/pkg/SKILL.md", DOC), ("repo-sha/pkg2/SKILL.md", b"ignore"), zipped=True)
        expect = {"SKILL.md": DOC, "assets/X.md": b"two"}
        self.assertEqual(read_source(raw, "pkg"), expect)
        self.assertEqual(read_source(raw, "repo-sha/pkg"), expect)
        self.rejected(raw)
        self.rejected(raw, "missing")
        self.rejected(raw, "../pkg")
        self.rejected(raw, "pkg/..")
        self.rejected(raw, "/pkg")

    def test_ambiguous(self):
        self.rejected(archive(("pkg/SKILL.md", DOC), ("pkg/pkg/SKILL.md", DOC)), "pkg")

    def test_zip_names(self):
        for bad in ["../bad-marker", "/bad-marker", "./a", "a//b", "a/../b", "x:y",
                    "CON", "com1.txt", "LPT².f", "AUX .txt", "name. ", "name.", "x\x7f", "foo?bar",
                    "LONgNa~1.md", "NUL", "d/\u202efile", "ＳＫＩＬＬ.md", "skill.md", "SKILL.md",
                    "SKILL.md/x", "SKILL.md/", "a/" * 33, "a" * 256, "name//", "C:/file"]:
            with self.subTest(name=bad):
                self.rejected(archive(("SKILL.md", DOC), (bad, b"")))
        self.rejected(archive(("SKILL.md", DOC), ("DEMO/a", b""), ("Demo/b", b"")))
        self.rejected(archive(("SKILL.md", DOC), ("x", b""), ("x", b"")))
        self.rejected(archive(("SKILL.md", DOC), ("x/a", b""), ("x", b"")))
        self.rejected(archive(("SKILL.md", DOC), ("a!x", b"")).replace(b"a!x", b"a\x00x"))
        self.rejected(archive(("SKILL.md", DOC), ("a!x", b"")).replace(b"a!x", b"a\\x"))

    def test_zip_modes(self):
        for flags in [stat.S_IFLNK << 16, stat.S_IFIFO << 16, 0x400, 0x10]:
            name = zipfile.ZipInfo("link")
            name.external_attr = flags
            self.rejected(archive(("SKILL.md", DOC), (name, b"data")))
        self.rejected(archive(("SKILL.md", DOC), ("dir/", b"x")))
        raw = bytearray(archive(("SKILL.md", DOC)))
        off = raw.find(b"PK\x01\x02")
        raw[off + 8] |= 1  # encrypted
        self.rejected(bytes(raw))

    def test_zip_damage(self):
        raw = archive(("SKILL.md", DOC))
        self.rejected(raw[:-1])
        self.rejected(b"bad-marker-" + raw)
        self.rejected(raw + b"bad-marker")
        self.rejected(raw.replace(DOC, b"#" * len(DOC)))
        raw = bytearray(archive(("SKILL.md", DOC), ("a", b"")))
        end = raw.rfind(b"PK\x05\x06")
        struct.pack_into("<2H", raw, end + 8, 1, 1)
        self.rejected(bytes(raw))

    def test_limits(self):
        self.rejected(archive(("SKILL.md", b"A" * 200000), zipped=True))
        self.rejected(archive(("SKILL.md", b"x" * (safe_input.MAX_FILE + 1))))
        self.rejected(archive(("SKILL.md", DOC), *((str(i), b"") for i in range(safe_input.MAX_FILES))))
        raw = archive(("SKILL.md", DOC), ("b", DOC))
        with patch.object(safe_input, "MAX_TOTAL", len(DOC)):
            self.rejected(raw)
        with patch.object(safe_input, "MAX_ARCHIVE", 32):
            self.rejected(raw)
        with patch.object(safe_input, "MAX_MEMBERS", 1):
            self.rejected(raw)
        with patch.object(safe_input, "MAX_FILE", 1):
            self.rejected(self.dir)
            self.rejected(self.dir / "SKILL.md")


if __name__ == "__main__":
    main()
