"""Read the scripts tree and its consumers at a local Hermes commit. No checkout or execution."""
import argparse
import ast
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CATEGORIES = ("active", "compatibility", "recovery", "one_off", "retirement_candidate", "unknown")
# Retention rules only. No absence of references or Issue status can approve retirement.
REVIEWED = {
    "h454_stage1_pair_cutover.py": ("compatibility", "Блокировка закреплённых версий для H371 и старый переход пары"),
    "h454_native3_restored_rearm.py": ("recovery", "Повторная подготовка после подтверждённого возврата пары"),
    "h454_wss_native_status_evidence_rearm.py": ("recovery", "Архивирование подтверждённой попытки восстановления WSS"),
    "h455_brc_observer_refresh_cutover.py": ("one_off", "Отдельный переход наблюдателя со своей точкой возврата"),
    "h853_recovery_window.py": ("recovery", "Окно восстановления пары BRC/WSS"),
    "h297_staged_window.py": ("active", "Окно ранее подготовленного перехода #297"),
    "h297_observer_rollout.py": ("active", "Проверка и переход наблюдателя #297"),
    "h297_owner_client.py": ("active", "Клиент владельца для окна #297"),
    "script_inventory.py": ("active", "Инвентаризация сценариев в выбранной ревизии"),
}
TOKEN = re.compile(r"[\w.-]+")
PATTERN = re.compile(r"scripts/[\w./-]*\*[\w./*-]*")
CALL = re.compile(r"\b(?:python[3]?|node|bash|sh|pwsh|powershell|perl|install|cp)\s", re.I)


def _git(*args, data=b""):
    return subprocess.run(
        ["git", "--no-replace-objects", *args], cwd=ROOT, input=data, capture_output=True,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, check=True, timeout=30,
    ).stdout


def snapshot(sha):
    """Use only the requested commit's regular blobs, including nested scripts."""
    if not re.fullmatch("[0-9a-f]{40}", sha) or _git("cat-file", "-t", sha).strip() != b"commit":
        raise ValueError("commit_required")
    blobs, skipped = {}, []
    total = 0
    for entry in _git("ls-tree", "-rlz", "--full-tree", sha).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        path = name.decode("utf-8")
        mode, _, oid, size = meta.split()
        if mode not in (b"100644", b"100755"):
            if path.startswith("scripts/"):
                raise ValueError("unsupported_script_type")
            skipped.append(path)
            continue
        total += int(size)
        blobs[path] = oid
    if len(blobs) > 10000 or total > 96 * 1024 * 1024:
        raise ValueError("snapshot_too_large")
    batch = BytesIO(_git("cat-file", "--batch", data=b"".join(v + b"\n" for v in blobs.values())))
    files = {}
    for path, oid in blobs.items():
        name, kind, size = batch.readline().split()
        raw = batch.read(int(size))
        if (name, kind, len(raw), batch.read(1)) != (oid, b"blob", int(size), b"\n"):
            raise ValueError("incomplete_snapshot")
        if b"\0" in raw:
            skipped.append(path)
        else:
            files[path] = raw.decode("utf-8-sig", "replace")
    return files, skipped


def _imports(path, text, purposes, pins):
    if not path.endswith(".py") or ("scripts" not in text and not path.startswith("scripts/")):
        return
    try:
        tree = ast.parse(text)
    except SyntaxError:
        # Keep literal references even for a historical, incompatible Python version.
        return
    title = ast.get_docstring(tree, clean=False)
    if path.startswith("scripts/") and title and title.strip():
        purposes[path] = title.strip().splitlines()[0][:180]
    if path.startswith("scripts/"):
        for node in tree.body:
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name) and node.targets[0].id.endswith("_SHA256")
                    and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
                    and re.fullmatch("[0-9a-f]{64}", node.value.value)):
                pins[node.value.value][path] = node.lineno
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                yield item.name, node.lineno
        elif isinstance(node, ast.ImportFrom):
            parts = path.split("/")[:-node.level] if node.level else []
            base = ".".join(parts + ([node.module] if node.module else []))
            yield base, node.lineno
            for item in node.names:
                yield base + "." + item.name, node.lineno


def _channel(path):
    if path.startswith("tests/"):
        return "test"
    if path.startswith("docs/") or path.endswith(".md"):
        return "docs"
    if path.startswith(".github/workflows/"):
        return "ci"
    if path.endswith((".service", ".timer")):
        return "unit"
    if path.startswith("deploy/"):
        return "deploy"
    return "source"


def _references(paths, files):
    modules = {p[:-3].replace("/", "."): p for p in paths if p.endswith(".py")}
    names = defaultdict(set)
    for path in paths:
        names[PurePosixPath(path).name].add(path)
    refs = {p: {} for p in paths}
    purposes, pins = {}, defaultdict(dict)

    def add(target, kind, line):
        if target and target != source:
            refs[target].setdefault((channel, kind, source), line)

    for source, text in sorted(files.items()):
        channel = _channel(source)
        for module, number in _imports(source, text, purposes, pins):
            add(modules.get(module), "import", number)
        for number, line in enumerate(text.splitlines(), 1):
            if "." not in line and "*" not in line:
                continue
            if "scripts/" in line and "*" in line:
                for pattern in PATTERN.findall(line):
                    for path in paths:
                        if fnmatchcase(path, pattern):
                            add(path, "pattern", number)
            for token in TOKEN.findall(line):
                if "." not in token:
                    continue
                token = token.rstrip(".")
                direct = modules.get(token)
                if not direct and token.startswith("scripts."):
                    prefix = token
                    while prefix.count(".") > 1 and not direct:
                        prefix = prefix.rsplit(".", 1)[0]
                        direct = modules.get(prefix)
                matches = {direct} if direct else names.get(token)
                if not matches:
                    continue
                invocation = (line.lstrip().startswith(("ExecStart=", "ExecStartPre=")) or
                              (not line.lstrip().startswith(("#", "//")) and CALL.search(line)))
                for path in matches:
                    kind = "call" if invocation and (len(matches) == 1 or path in line) else "mention"
                    add(path, kind, number)
    # A shared input is a review lead, never proof of a call or interchangeability.
    for shared in pins.values():
        for path in shared:
            for peer, line in shared.items():
                if path != peer:
                    refs[path].setdefault(("source", "shared_pin", peer), line)
    return refs, purposes


def _label(relative):
    name = relative.rsplit(".", 1)[0].replace("_", " ")
    if "_e2e." in relative or "_smoke." in relative:
        return "Проверка сценария " + name
    if relative.endswith(".json"):
        return "Манифест зависимостей " + name
    if relative.endswith("SKILL.md"):
        return "Инструкции для проверки клиента HA-4"
    if relative.endswith((".ps1", ".cs")):
        return "Операция Windows " + name
    return "Вспомогательный компонент " + name


def _describe(path, refs, purposes):
    relative = path.removeprefix("scripts/")
    if relative in REVIEWED:
        category, purpose = REVIEWED[relative]
        return category, purpose, "reviewed_path"
    if re.search(r"_(?:rollback|restore|recovery)(?:_|\.)", relative) and "_e2e." not in relative:
        return "recovery", "Проверка или восстановление прежнего состояния", "recovery_name_keep"
    purpose = purposes.get(path) or _label(relative)
    for channel, kind, _ in sorted(refs):
        if channel in ("source", "unit", "deploy", "ci") and kind in ("import", "call"):
            return "active", purpose, channel + "_" + kind
    return "unknown", purpose, "review_required"


def inventory(sha, files, skipped=()):
    paths = sorted(p for p in files if p.startswith("scripts/"))
    if not paths or any(p.startswith("scripts/") for p in skipped):
        raise ValueError("scripts_incomplete")
    refs, purposes = _references(paths, files)
    entries = []
    for path in paths:
        category, purpose, basis = _describe(path, refs[path], purposes)
        evidence = [dict(channel=c, kind=k, path=p, line=n)
                    for (c, k, p), n in sorted(refs[path].items())]
        entries.append(dict(path=path, category=category, purpose=purpose, basis=basis, references=evidence))
    counts = Counter(item["category"] for item in entries)
    return dict(schema="hermes-script-inventory-v1", sha=sha, total=len(paths),
                numbered=sum(bool(re.match(r"scripts/h[0-9]", p)) for p in paths),
                h454=sum(p.startswith("scripts/h454_") for p in paths),
                counts={name: counts[name] for name in CATEGORIES}, entries=entries,
                skipped=sorted(skipped), exhaustive_consumers=False, removal_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha", help="Full 40-character local commit ID")
    parser.add_argument("--summary", action="store_true", help="Omit per-file entries and sources")
    args = parser.parse_args()
    try:
        result = inventory(args.sha, *snapshot(args.sha))
    except (ValueError, OSError, subprocess.SubprocessError, RecursionError):
        parser.error("Cannot inventory the complete scripts tree at this commit")
    if args.summary:
        del result["entries"], result["skipped"]
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
