"""Offline admission tests. No registry, image or Docker client required."""

import io
import json
import tarfile
import unittest

from scripts import ha1_candidate as candidate


class CandidateTest(unittest.TestCase):
    def setUp(self):
        self.stamp = {
            "schemaVersion": 2, "commit": candidate.COMMIT, "dirty": False,
            "source": "ci", "distribution": "docker", "updateMechanism": "external",
            "baseVersion": "1.1.2", "displayVersion": "1.1.2", "distance": 0, "payload": "bootstrap",
        }
        self.marker = {
            "deployment_kind": "image", "image": "nousresearch/hermes-agent", "manager": "docker",
            "revision": candidate.COMMIT, "schema": 1, "version": "1.0.6",
        }
        self.image = {"Os": "linux", "Architecture": "amd64", "Id": candidate.IMAGE.split("@")[1],
                      "RepoDigests": [candidate.IMAGE]}

    def test_release_tag_and_package_version_have_different_roles(self):
        refs = (candidate.TAG_OBJECT + "\trefs/tags/v1.1.2\n"
                + candidate.COMMIT + "\trefs/tags/v1.1.2^{}\n")
        candidate.verify_tag(refs)
        candidate.verify_image(self.image)
        candidate.verify_identity(self.stamp, self.marker)
        with self.assertRaises(ValueError):
            candidate.verify_tag(refs.replace(candidate.COMMIT, "a" * 40))
        with self.assertRaises(ValueError):
            candidate.verify_identity(self.stamp, dict(self.marker, version="1.1.2"))

    def test_unknown_or_forged_build_is_refused(self):
        for drift in ({"commit": "a" * 40}, {"commit": "0" * 40}, {"baseVersion": "unknown"},
                      {"displayVersion": None}, {"dirty": 0}, {"distance": False},
                      {"payload": "light"}, {"distribution": "desktop-app"}):
            with self.subTest(drift=drift), self.assertRaises(ValueError):
                candidate.verify_identity(self.stamp | drift, self.marker)
        for incomplete in ({}, self.stamp):
            with self.assertRaises(ValueError):
                candidate.verify_identity(incomplete, {})

    def test_wrong_platform_or_digest_is_refused(self):
        for drift in ({"Architecture": "arm64"}, {"Os": "windows"}, {"RepoDigests": None},
                      {"RepoDigests": ["nousresearch/hermes-agent:latest"]}, {"Id": candidate.COMMIT}):
            with self.subTest(drift=drift), self.assertRaises(ValueError):
                candidate.verify_image(self.image | drift)

    def test_correct_stamps_do_not_admit_substituted_source(self):
        files = {candidate.STAMP: json.dumps(self.stamp), candidate.MARKER: json.dumps(self.marker),
                 candidate.ROOT + "LICENSE": b"modified"}
        with self.assertRaisesRegex(ValueError, "source mismatch"):
            candidate.verify_files(files.__getitem__)

    def test_container_link_is_not_a_file(self):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as archive:
            link = tarfile.TarInfo("LICENSE")
            link.type = tarfile.SYMTYPE
            link.linkname = "other"
            archive.addfile(link)
        with self.assertRaisesRegex(ValueError, "unexpected archive member"):
            candidate.read_file(raw.getvalue(), candidate.ROOT + "LICENSE")
