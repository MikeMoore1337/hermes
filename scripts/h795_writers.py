"""H795 diagnostic: test active and stopped ECC transactions against native uninstall."""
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
const assert = require('node:assert/strict');
const paused = process.argv[1] === 'paused';
const db = '/test-home/.claude/ecc/state.db', lock = db+'.ecc-state.lock';
const wait = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,ms);
const writer = async () => {
  const fs = require('node:fs');
  const store = await require('./scripts/lib/state-store').createStateStore();
  const sql = store._database;
  const deadline = performance.now()+100000;
  sql.transaction(() => {
    sql.prepare('CREATE TABLE h795_counter(n INTEGER)').run();
    sql.prepare('INSERT INTO h795_counter VALUES (0)').run();
    let n=0;
    do {
      if (performance.now()>deadline) throw Error('writer deadline');
      sql.prepare('UPDATE h795_counter SET n=n+1').run();
      fs.writeFileSync('/tmp/next',String(++n));
      fs.renameSync('/tmp/next','/tmp/progress');
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,30);
    } while (!fs.existsSync('/tmp/finish'));
    sql.prepare('INSERT INTO h795_counter VALUES (-1)').run();
  })();
  store.close();
};
const child = cp.spawn(process.execPath,['-e','('+writer.toString()+')()'],{stdio:'ignore'});
const state = () => fs.readFileSync('/proc/'+child.pid+'/status','utf8').match(/^State:\s+(\w)/m)[1];
const count = () => Number(fs.readFileSync('/tmp/progress','utf8'));
const digest = p => require('node:crypto').createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const identity = () => {
  const s = fs.lstatSync(lock,{bigint:true});
  assert.equal(JSON.parse(fs.readFileSync(lock)).pid,child.pid);
  return [s.dev,s.ino,s.ctimeNs,s.mtimeNs,digest(lock)].join(':');
};
const result={};
try {
  for(let i=0;i<500 && !fs.existsSync('/tmp/progress');i++) wait(10);
  const original=identity(), bytes=digest(db);
  if(paused){
    assert(child.kill('SIGSTOP'));
    for(let i=0;i<100 && state()!=='T';i++) wait(10);
    assert.equal(state(),'T');
    const t=performance.now();
    wait(65000);
    result.stopped_ms=Math.round(performance.now()-t);
  }
  result.before=state();
  result.initial=count();
  result.same_before=identity()===original;
  const start=performance.now();
  const u=cp.spawnSync(process.execPath,process.argv.slice(2),{encoding:'utf8',timeout:20000,maxBuffer:8388608});
  result.wait_ms=Math.round(performance.now()-start);
  result.after=state();
  result.final=count();
  result.exit=u.status;
  result.same_lock=identity()===original;
  result.same_db=digest(db)===bytes;
  result.busy=/state store is busy/i.test(u.stdout);
  result.projection=JSON.parse(u.stdout).installStateProjection?.status;
} catch(e) {result.error=e.name;result.line=e.stack.match(/\[eval\]:(\d+)/)?.[1];}
finally {
  fs.writeFileSync('/tmp/finish','1');
  if(paused) result.resumed=child.kill('SIGCONT');
}
child.on('close',(code,signal)=>{
  console.log(JSON.stringify({...result,code,signal,lock_released:!fs.existsSync(lock)}));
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
        rc, w = native(report, "concurrent-"+stage, ecc, home, ["-e",WATCH,stage,*UNINSTALL])
        case["witness"] = w
        assert rc == 0 and "error" not in w
        def verify():
            state = inspect()
            with closing(sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1", uri=True)) as conn:
                state["counter"] = [r[0] for r in conn.execute("SELECT n FROM h795_counter ORDER BY n")]
            return state
        case["after_writer"] = verify()
        rc, result = native(report, "retry-"+stage, ecc, home)
        case["retry"] = dict(exit=rc,projection=result.get("installStateProjection",{}).get("status"),**verify())
        if stage == "paused":
            assert w["before"] == w["after"] == "T" and w["initial"] == w["final"]
            assert w["resumed"] and w["stopped_ms"] >= 65000
        else:
            assert w["final"] > w["initial"] > 0
        assert w["code"] == 0 and w["signal"] is None
        assert w["same_before"] and w["same_lock"] and w["same_db"] and w["lock_released"]
        assert w["busy"] and w["wait_ms"] >= 5000
        a, b = case["after_writer"], case["retry"]
        for sample in (a,b):
            assert sample["integrity"] and sample["foreign_ok"] and sample["owner_ok"]
            assert sample["counter"][0] == -1 and sample["counter"][1] >= w["final"]
        assert a["counter"] == b["counter"] and a["own_projection"]
        case["writer_protected"] = True
        case["retry_ok"] = (rc == 0 and b["projection"] == "ok" and not any(
            b[k] for k in ("own_projection","extra_count","remaining","manifest")))
        case["fail_closed"] = w["exit"] != 0 and a["manifest"] and a["remaining"] == len(managed)

if __name__=="__main__":
    require_runner()
    ecc = Path(sys.argv[1])
    report = dict(provenance=checked_checkout(ecc),original_calls=[])
    for stage in ("active","paused"):
        try:
            probe(report,stage,ecc)
        except Exception as exc:
            report.setdefault(stage,{})["error"] = [type(exc).__name__,exc.__traceback__.tb_next.tb_lineno]
        Path("h795-writers.json").write_text(json.dumps(report,indent=2))
    if not all(all(report[s].get(k) for k in ("writer_protected","retry_ok","fail_closed")) for s in ("active","paused")):
        sys.exit(1)
