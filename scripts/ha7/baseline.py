"""Second immutable image for an offline migration exercise only. Never the live H-01 derivative."""

import json

from scripts.ha1_candidate import ROOT, STAMP, require
from scripts.verify_v0222_image_jwt_subset import EXPECTED, _blob_hash
from scripts.verify_v0222_immutable import EXPECTED_SOURCE as COMMIT, IMAGE, IMAGE_DIGEST

TAG = "v0.22.2"
CONFIG = "sha256:02e7aa0e84123fa0e9b22686e7a2bfb7d85fd59821d4d28812a3e07f3061cf41"


def image_ref(mirror=False):
    return ("mirror.gcr.io/" if mirror else "") + IMAGE


def verify_image(info, *, mirror=False):
    require(info.get("Os") == "linux" and info.get("Architecture") == "amd64", "wrong platform")
    require(info.get("Id") in (CONFIG, IMAGE_DIGEST)
            and image_ref(mirror) in (info.get("RepoDigests") or []), "baseline image mismatch")


def verify_files(read):
    stamp = json.loads(read(STAMP))
    require(stamp.get("commit") == COMMIT and stamp.get("dirty", False) is False, "baseline stamp")
    for path, digest in EXPECTED.items():
        require(_blob_hash(read(ROOT + path)) == digest, "baseline source mismatch: " + path)
