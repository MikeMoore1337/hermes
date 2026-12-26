"""Synthetic archives only; no live Docker, no extraction."""
import io
import tarfile
import unittest

from scripts.h33_cold_rootfs_evidence import EvidenceHold, compare_exports, inspect_export


def archive(entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, body, options in entries:
            entry = tarfile.TarInfo(name)
            entry.mode = 0o644
            entry.size = len(body)
            for key, value in options.items():
                setattr(entry, key, value)
            tar.addfile(entry, io.BytesIO(body))
    data.seek(0)
    return data


class RootfsEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.entries = [
            ("etc", b"", {"type": tarfile.DIRTYPE, "mode": 0o755}),
            ("etc/config", b"fixture", {"uid": 1000, "mtime": 42}),
            ("link", b"", {"type": tarfile.SYMTYPE, "linkname": "/etc/config"}),
            ("hard", b"", {"type": tarfile.LNKTYPE, "linkname": "etc/config"}),
        ]

    def test_equal_permuted_exports(self):
        result = compare_exports(archive(self.entries), archive(list(reversed(self.entries))))
        self.assertEqual(result.entries, 4)
        self.assertEqual(len(result.manifest_sha256), 64)

    def test_content_drift_is_redacted(self):
        changed = list(self.entries)
        changed[1] = ("etc/config", b"different", changed[1][2])
        with self.assertRaisesRegex(EvidenceHold, "^ROOTFS_VISIBLE_EXPORT_DRIFT$"):
            compare_exports(archive(self.entries), archive(changed))

    def test_metadata_drift(self):
        for options in ({"mode": 0o600}, {"uid": 1001}, {"gid": 7}, {"mtime": 43},
                        {"pax_headers": {"SCHILY.xattr.user.fixture": "changed"}}):
            with self.subTest(options=options):
                modified = list(self.entries)
                name, body, metadata = modified[1]
                modified[1] = (name, body, metadata | options)
                with self.assertRaisesRegex(EvidenceHold, "ROOTFS_VISIBLE_EXPORT_DRIFT"):
                    compare_exports(archive(self.entries), archive(modified))

    def test_symlink_and_hardlink_drift(self):
        changed = list(self.entries)
        changed[2] = ("link", b"", {"type": tarfile.SYMTYPE, "linkname": "/other"})
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_VISIBLE_EXPORT_DRIFT"):
            compare_exports(archive(self.entries), archive(changed))
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_HARDLINK_UNSUPPORTED"):
            inspect_export(archive([("hard", b"", {"type": tarfile.LNKTYPE, "linkname": "missing"})]))

    def test_reject_unsafe_paths_and_duplicates(self):
        for name in ("/absolute", "../escape", "a/../b", "a//b"):
            with self.subTest(name=name), self.assertRaisesRegex(EvidenceHold, "ROOTFS_PATH_INVALID"):
                inspect_export(archive([(name, b"x", {})]))
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_DUPLICATE_PATH"):
            inspect_export(archive([("same", b"x", {}), ("./same", b"x", {})]))

    def test_reject_special_and_symlink_parent(self):
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_TYPE_UNSUPPORTED"):
            inspect_export(archive([("fifo", b"", {"type": tarfile.FIFOTYPE})]))
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_PARENT_NOT_DIRECTORY"):
            inspect_export(archive([("parent", b"", {"type": tarfile.SYMTYPE, "linkname": "/tmp"}),
                                    ("parent/file", b"x", {})]))

    def test_reject_trailing_data_or_truncation(self):
        data = archive(self.entries).getvalue()
        with self.assertRaises(EvidenceHold):
            inspect_export(io.BytesIO(data[:512]))
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_TRAILING_DATA"):
            inspect_export(io.BytesIO(data + b"x" * 512))

    def test_refuse_same_stream_and_empty(self):
        data = archive(self.entries)
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_SAME_STREAM"):
            compare_exports(data, data)
        with self.assertRaisesRegex(EvidenceHold, "ROOTFS_EMPTY"):
            inspect_export(archive([]))


if __name__ == "__main__":
    unittest.main()
