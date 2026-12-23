"""H795 diagnostic: kill only our native child at observed filesystem boundaries."""
import json
import sqlite3
import sys
from contextlib import ExitStack, closing
from pathlib import Path
from scripts.h795_ecc_native_negative_regression import (
    KNOWN_RESIDUAL, UNINSTALL, checked_checkout, native, new_home, require_runner,
    seed_session_and_decision, snapshot, sqlite_semantic_snapshot,
)

WATCH = r"""
const fs = require('node:fs'), cp = require('node:child_process');
const db = process.argv[1] === 'projection';
const root = db ? '/test-home/.claude/ecc' : '/test-home/.hermes';
let hit = false;
const watcher = fs.watch(root, {recursive: !db}, (event, name) => {
  if (hit || !name || event !== 'rename') return;
  if (db ? !(name.startsWith('.state.db.'+child.pid+'.') && name.endsWith('.tmp')
             && fs.existsSync(root+'/'+name)) : fs.existsSync(root+'/'+name)) return;
  hit = child.kill('SIGKILL');
});
const child = cp.spawn(process.execPath, process.argv.slice(2), {stdio:'ignore'});
const timer = setTimeout(() => child.kill('SIGKILL'), 45000);
child.on('close', (code,signal) => {
  clearTimeout(timer);
  watcher.close();
  console.log(JSON.stringify({hit,code,signal}));
});
"""

def probe(report, stage, ecc):
    with ExitStack() as stack:
        home, _ = new_home(stack, name="installed-then-uninstalled")
        base = snapshot(home)
        rc, _ = native(report, "install-"+stage, ecc, home,
                       ["./install.sh","--target","hermes","--profile","minimal","--json"], "/bin/bash")
        assert rc == 0
        db = home / KNOWN_RESIDUAL
        seed_session_and_decision(db)
        with closing(sqlite3.connect(db)) as conn:
            # Add a second root and a bounded synthetic session to widen the write window.
            conn.execute("CREATE TEMP TABLE extra AS SELECT * FROM install_state")
            conn.execute("UPDATE extra SET target_root='/unrelated-h795-owner/.hermes'")
            conn.execute("INSERT INTO install_state SELECT * FROM extra")
            conn.execute("UPDATE sessions SET snapshot=? WHERE id='h795-session'",
                         (json.dumps({"padding":"x"*(8*1024*1024)}),))
            conn.commit()
        before = snapshot(home)
        rows = sqlite_semantic_snapshot(db)
        manifest = ".hermes/ecc-install-state.json"
        managed = {k for k in before if k.startswith(".hermes/")} - set(base) - {manifest}
        assert managed and manifest in before and rows["table_counts"]["install_state"] == 2

        def inspect():
            files = snapshot(home)
            current = sqlite_semantic_snapshot(db)
            with closing(sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1", uri=True)) as conn:
                roots = [r[0] for r in conn.execute("SELECT target_root FROM install_state")]
                integrity = conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
                foreign = conn.execute("SELECT * FROM install_state WHERE target_root=?",
                                      ("/unrelated-h795-owner/.hermes",)).fetchall()
            return dict(integrity=integrity, same_bytes=files.get(KNOWN_RESIDUAL)==before[KNOWN_RESIDUAL],
                        same_rows=current==rows, foreign_ok=foreign==expected and all(
                            current["table_hashes"][t]==rows["table_hashes"][t] for t in ("sessions","decisions")),
                        owner_ok=all(files.get(k)==v for k,v in base.items()),
                        own_projection="/test-home/.hermes" in roots, manifest=manifest in files,
                        remaining=len(managed.intersection(files)),
                        extra_count=len(files.keys()-before.keys()),
                        temp_count=sum(k.endswith(".tmp") for k in files))
        with closing(sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1", uri=True)) as conn:
            expected = conn.execute("SELECT * FROM install_state WHERE target_root=?",
                                    ("/unrelated-h795-owner/.hermes",)).fetchall()
        assert len(expected)==1
        case = report[stage] = {"managed":len(managed)}
        rc, killed = native(report, "watch-"+stage, ecc, home, ["-e",WATCH,stage,*UNINSTALL])
        case.update(witness=killed, interrupted=inspect())
        assert rc==0 and killed=={"hit":True,"signal":"SIGKILL","code":None}
        cut = case["interrupted"]
        if stage=="projection":
            assert cut["temp_count"] and cut["same_bytes"]
        else:
            assert 0 < cut["remaining"] < len(managed)
        for i in range(2):
            rc, result = native(report, f"retry-{stage}-{i}", ecc, home)
            case[f"retry{i+1}"] = dict(exit=rc,projection=result.get("installStateProjection",{}).get("status"),**inspect())
        for state in (cut,case["retry1"],case["retry2"]):
            assert state["integrity"] and state["foreign_ok"] and state["owner_ok"]
        final = case["retry2"]
        case["recovered"] = not (final["remaining"] or final["extra_count"] or final["manifest"]
                                  or final["own_projection"] or final["exit"] or final["projection"]=="warning")

if __name__=="__main__":
    require_runner()
    ecc = Path(sys.argv[1])
    report = dict(provenance=checked_checkout(ecc),original_calls=[])
    for stage in ("removal","projection"):
        try:
            probe(report,stage,ecc)
        except Exception as exc:
            report.setdefault(stage,{})["error"] = [type(exc).__name__,exc.__traceback__.tb_next.tb_lineno]
        Path("h795-interrupt.json").write_text(json.dumps(report,indent=2))
    if not all(report[s].get("recovered") for s in ("removal","projection")):
        sys.exit(1)
