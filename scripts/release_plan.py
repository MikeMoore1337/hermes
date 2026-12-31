"""Offline estimate only. No deployment, network, checkout or reuse authority."""
import argparse
from collections import Counter
import json
import re
import subprocess
import tarfile

MODULES = set("ops_watch qa_advisor research_scout scripts agent_budget editorial_review knowledge_quality content_research marketing plugins".split())
PANEL = {"control_center", "research_scout"}


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args])


def plan(source, target, panel, block=4096):
    """Use operator-confirmed source and actual UI SHA from the latest receipt."""
    if not all(re.fullmatch("[0-9a-f]{40}", x) for x in (source, target, panel)):
        raise ValueError("expected three full revisions")
    if block < 512 or block > 65536 or block & (block - 1):
        raise ValueError("invalid block size")
    for rev in (source, target, panel):
        if git("cat-file", "-t", rev).strip() != b"commit":
            raise ValueError("expected commit")
    steps = []
    tip = target
    for line in git("rev-list", "--parents", "--first-parent", source + ".." + target).decode().splitlines():
        rev, parent, *_ = line.split()
        paths = git("diff", "--no-renames", "--name-only", "-z", parent, rev).split(b"\0")
        counts = Counter(p.split(b"/", 1)[0].decode() for p in paths if p)
        steps.append(dict(sha=rev, components=counts))
        tip = parent
    if tip != source:
        raise ValueError("source is not on target first-parent chain")
    changed = bool(git("diff", "--name-only", panel, target, "--", *sorted(PANEL)))
    costs = Counter()
    with subprocess.Popen(["git", "archive", target], stdout=subprocess.PIPE) as proc:
        with proc.stdout, tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for entry in archive:
                if not (entry.isfile() or entry.isdir()):
                    raise ValueError("unsupported archive member")
                costs[entry.name.split("/")[0]] += ((entry.size + block - 1) // block) * block + max(16384, 4 * block)
        if proc.wait():
            raise ValueError("archive failed")
    if not (MODULES | PANEL) <= costs.keys():
        raise ValueError("missing component")
    copies = sum(costs[x] for x in MODULES) + sum(costs[x] for x in PANEL)
    return dict(source=source, panel=panel, target=target, steps=steps[::-1],
                rollback=dict(source=source, panel=panel, backup="BACKUP from new receipt"),
                restart="full" if changed else "full unless live proof matches",
                reuse_authorized=False, block=block, reserve_bytes=5 * 1024**3,
                estimated_extra_bytes=sum(costs.values()) + copies + 80 * 1024**2 + 31_000_000)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("source", "target", "panel"):
        parser.add_argument(key)
    parser.add_argument("--block", type=int, default=4096)
    print(json.dumps(plan(**vars(parser.parse_args())), indent=2))
