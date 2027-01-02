import os
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch, Mock

from scripts import hc_owner_broker as broker


@unittest.skipUnless(sys.platform == "linux", "systemd credentials")
class CredentialTests(unittest.TestCase):
    def check(self, data, mode=0o440, readonly=True, user=0, group=0, directory=False):
        info = Mock(st_mode=mode, st_uid=user, st_gid=group)
        with patch.object(os, "geteuid", return_value=967), \
                patch.object(os, "statvfs", return_value=Mock(f_flag=int(readonly))), \
                patch.object(os, "getxattr", return_value=data):
            return broker._private_credential(Path("/unused"), info, directory=directory)

    def acl(self, access=4, uid=967, group=0, other=0):
        return struct.pack("<IHHIHHIHHIHHIHHI", 2, 1, access, 0xffffffff, 2, access, uid,
                           4, group, 0xffffffff, 16, access, 0xffffffff, 32, other, 0xffffffff)

    def test_exact_systemd_directory_and_file(self):
        self.assertTrue(self.check(self.acl()))
        self.assertTrue(self.check(self.acl(5), 0o550, directory=True))
        self.assertTrue(self.check(None, 0o400, user=967))

    def test_foreign_or_broad_access_denied(self):
        for data in (self.acl(uid=968), self.acl(group=4), self.acl(other=4),
                     self.acl(6), self.acl()[:-1], self.acl()+bytes(8), b""):
            self.assertFalse(self.check(data))
        for args in (dict(mode=0o444), dict(mode=0o640), dict(user=968),
                     dict(group=968), dict(readonly=False), dict(directory=True)):
            self.assertFalse(self.check(self.acl(), **args))

    def test_missing_acl_denied(self):
        with patch.object(os, "geteuid", return_value=967), \
                patch.object(os, "statvfs", return_value=Mock(f_flag=os.ST_RDONLY)), \
                patch.object(os, "getxattr", side_effect=OSError()):
            info = Mock(st_mode=0o440, st_uid=0, st_gid=0)
            self.assertFalse(broker._private_credential(Path("/unused"), info, directory=False))

    def test_credential_names(self):
        with patch.dict(os.environ, CREDENTIALS_DIRECTORY="/run/credentials/test.service"):
            for name in ("..", ".", "", "../x", "/tmp/file"):
                with self.assertRaises(broker.ServiceDenied):
                    broker.credential(name)
