"""HA-1.1. Offline pre-start verification of the upstream Docker artifact."""

import hashlib
import io
import json
import tarfile
import tomllib

UPSTREAM = "https://github.com/NousResearch/hermes-agent.git"
COMMIT = "d8778557d325ba4ad5c7da02ec9717c7e7b72e66"
TAG = "v1.1.2"
TAG_OBJECT = "e143806669d1f8ae13c5d965afc4959afe017f7a"
IMAGE = "nousresearch/hermes-agent@sha256:308bac0793647f1280ffd03c3f9c923ff783df005856398ec4d3bd2bf53d4a42"
# The classic image store returns the config ID, containerd the manifest.
IMAGE_IDS = {IMAGE.split("@")[1], "sha256:6f33359c3906f10c36f41a16dd643ed8b29d747fa43ba84ac7a0a4a468821e35"}
ROOT = "/opt/hermes/"
STAMP = ROOT + "install-stamp.json"
MARKER = "/etc/hermes/image-provenance.json"
# sha256(git show <COMMIT>:<path>), raw bytes with no working-tree filters.
SOURCE = {
    "LICENSE": "15557f5853f3906298ffc1da1b977def39b65bd7f7c63d6cc3d5161ea5c505e3",
    "pyproject.toml": "68124a3bd37cc57d2600be457b7b2e818da4bda95f2b67b34c6bf499560a279e",
    "uv.lock": "82157d14896c0cbef8887584ad78fc2972513415ea4abfb7d3c5778e9714e695",
    "pnpm-lock.yaml": "042a0a7a3b00ce2d8f9f965f34e7e3c709ba8505a96cf0c50002f7a735dfe483",
    "hermes_cli/version_info.py": "36ad64251a757ed5588d5d6cd44462faf9f320a719532d163ae2c33edf03008e",
    "hermes_cli/gateway_client.py": "fb186b53a6c37ce4cbafdb22a434f18a99ac71e3dff07e1a462ba8e9ff943016",
    "hermes_cli/main.py": "2498dc2563e4a7fb8aa6f3936c8e6774a52488ab706ba66e12bf9469527608bb",
    "hermes_cli/gateway_chat.py": "24176a510699f4f1b2a443d57131795b80fc9b6245fccc3db73fc6e04f109c20",
    "gateway/run.py": "74e49ff9bd4f3a19e5ebb09af6e6d92ae00c914574299fa73e9b9a5af498a01d",
    "run_agent.py": "1f58c2a5737ddfc1270a5fbd186b5a715074067bd3030140d4e6003bf6345d5e",
}
DEPENDENCIES = {
    "openai": "2.54.0", "websockets": "15.0.1", "httpx": "0.28.1",
    "pydantic": "2.14.4", "aiohttp": "3.14.5",
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify_tag(refs):
    tag = "refs/tags/" + TAG
    require(set(refs.splitlines()) == {TAG_OBJECT + "\t" + tag, COMMIT + "\t" + tag + "^{}"},
            "unexpected upstream tag or peeled commit")


def image_ref(mirror=False):
    return ("mirror.gcr.io/" if mirror else "") + IMAGE


def verify_image(info, *, mirror=False):
    require(info.get("Os") == "linux" and info.get("Architecture") == "amd64", "wrong platform")
    require(info.get("Id") in IMAGE_IDS and image_ref(mirror) in (info.get("RepoDigests") or []),
            "image identity mismatch")


def verify_identity(stamp, marker):
    expected = {
        "schemaVersion": 2, "commit": COMMIT, "dirty": False, "source": "ci",
        "distribution": "docker", "updateMechanism": "external", "baseVersion": TAG[1:],
        "displayVersion": TAG[1:], "distance": 0, "payload": "bootstrap",
    }
    for key, value in expected.items():
        require(type(stamp.get(key)) is type(value) and stamp[key] == value, "bad stamp: " + key)
    require(marker == {
        "deployment_kind": "image", "image": "nousresearch/hermes-agent", "manager": "docker",
        "revision": COMMIT, "schema": 1, "version": "1.0.6",
    }, "bad image provenance")


def read_file(archive, path):
    # docker cp to stdout returns a tar. Never extract it to the host filesystem.
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        member, = tar.getmembers()
        require(member.isfile() and member.name == path.split("/")[-1] and member.size <= 16 << 20,
                "unexpected archive member")
        return tar.extractfile(member).read()


def verify_files(read):
    verify_identity(json.loads(read(STAMP)), json.loads(read(MARKER)))
    for path, digest in SOURCE.items():
        content = read(ROOT + path)
        require(hashlib.sha256(content).hexdigest() == digest, "source mismatch: " + path)
        if path == "uv.lock":
            packages = tomllib.loads(content.decode())["package"]
            locked = {(item["name"], item["version"]) for item in packages}
    for name, version in DEPENDENCIES.items():
        require((name, version) in locked, "dependency not locked: " + name)
        meta = read(ROOT + f".venv/lib/python3.14/site-packages/{name}-{version}.dist-info/METADATA")
        require(b"Version: " + version.encode() in meta.splitlines()
                and b"Name: " + name.encode() in meta.splitlines(), "dependency mismatch: " + name)
