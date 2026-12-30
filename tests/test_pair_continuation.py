"""Restart the real ID state machine against synthetic objects, never a daemon."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys

from scripts import pair_journal as j
from scripts import pair_review as review
from tests.pair_copy_cases import NEW, NOW, OLD, ROOT, finish, fixture, simulate, write
from tests.test_pair_journal import Copies


def continue_copy(folder, data, events, request, *, consent=False):
    """Test-only consumer. The common review cannot supply the second decision."""
    with review.review_locked(folder, data, request=request, clock=lambda: NOW) as report:
        expected = {"resume": "REVIEW_RESUME", "recover": "REVIEW_RECOVERY"}[request]
        if report["next_check"] != expected or consent is not True:
            return False
        kind = data["reference"]["kind"]
        if request == "resume":
            write(folder, {"prepared": fixture(kind)[1]["prepared"]})
        simulate(data, request == "recover", events)
        finish(folder, kind, "restored" if request == "recover" else "committed")
        return True


def crash(data, undo, step):
    result = subprocess.run([sys.executable, "-B", "-m", "tests.pair_copy_cases"],
                            input=json.dumps([data, undo, step]), text=True,
                            capture_output=True, timeout=15, cwd=ROOT)
    if result.returncode != 73:
        raise AssertionError(result.stderr[:500])
    return json.loads(result.stdout)


class Restart(Copies):
    def assert_final(self, folder, data, events, outcome):
        before = {p.name: p.read_bytes() for p in folder.iterdir()}
        self.assertEqual(self.read(folder, data)["stage"], outcome)
        self.assertEqual(before["prepared"], before[outcome])
        for request in ("resume", "recover"):
            self.assertFalse(continue_copy(folder, data, events, request, consent=True))
        self.assertEqual(before, {p.name: p.read_bytes() for p in folder.iterdir()})
        self.assertEqual([o["id"] for o in data["observation"]["objects"]], OLD + NEW)

    def test_kill_after_every_step_reopen_and_count_each_operation(self):
        for kind in j.PREFIXES:
            reference, _ = fixture(kind)
            forward, backward = [], []
            simulate(reference, False, forward)
            simulate(reference, True, backward)
            self.assertEqual((len(forward), len(backward)), (8, 8))
            for undo in (False, True):
                for step in range(1, 9):
                    with self.subTest(kind=kind, undo=undo, step=step):
                        folder, data = self.copy(kind)
                        if undo:
                            simulate(data, False, [])
                        restarted, events = crash(data, undo, step)
                        self.assertEqual(events, (backward if undo else forward)[:step])
                        report = self.read(folder, restarted)
                        if step < 8:
                            self.assertEqual(report["stage"], "partial")
                        if step == 8 and not undo:
                            # Last start may precede a lost commit reply. Never guess.
                            self.assertEqual(report["stage"], "commit_unconfirmed")
                            self.assertEqual(report["next_check"], "AUDIT_ONLY")
                            for request in ("recover", "resume"):
                                self.assertFalse(continue_copy(folder, restarted, events, request, consent=True))
                            self.assertEqual(events, forward)
                            continue
                        self.assertTrue(continue_copy(folder, restarted, events, "recover", consent=True))
                        self.assert_final(folder, restarted, events, "restored")
                        expected = backward if undo else forward[:step] + backward[8-step:]
                        self.assertEqual(events, expected)

    def test_process_exit_at_each_durable_record(self):
        for kind in j.PREFIXES:
            data, frames = fixture(kind)
            for n in range(len(frames) + 2):
                with self.subTest(kind=kind, records=n):
                    parent = Path(kind + str(n))
                    parent.mkdir(mode=0o700)
                    result = subprocess.run([sys.executable, "-B", "-m", "tests.pair_copy_cases"],
                                            input=json.dumps([data, "publish", n]), text=True,
                                            cwd=parent, env={**os.environ, "PYTHONPATH": str(ROOT)},
                                            capture_output=True, timeout=15)
                    self.assertEqual(result.returncode, 73, result.stderr)
                    if n > len(frames):
                        simulate(data, False, [])
                        expected = "AUDIT_ONLY"
                    elif n == len(frames):
                        expected = "REVIEW_RECOVERY"
                    elif kind == j.STAGED and n:
                        expected = "REVIEW_RESUME"
                    else:
                        expected = "RECONCILE_ONLY"
                    folder = parent / "copy"
                    first = self.read(folder, data)
                    self.assertEqual(first["next_check"], expected)
                    self.assertEqual(first, self.read(folder, data))

    def test_crash_before_publication_of_each_staged_id(self):
        for published, created in ((1, 0), (1, 1), (2, 1), (2, 2), (3, 2)):
            with self.subTest(published=published, created=created):
                folder, data = self.copy(j.OBSERVER, prefix=published)
                del data["observation"]["objects"][2+created:]
                del data["reference"]["new"][published-1:]
                data["observation"]["binding"] = j.fingerprint(data["reference"])
                before = {p.name: p.read_bytes() for p in folder.iterdir()}
                events = []
                for _ in range(2):
                    self.assertEqual(self.read(folder, data)["next_check"], "RECONCILE_ONLY")
                    for request in ("resume", "recover"):
                        self.assertFalse(continue_copy(folder, data, events, request, consent=True))
                self.assertEqual(events, [])
                self.assertEqual(len(data["observation"]["objects"]), 2+created)
                self.assertEqual(before, {p.name: p.read_bytes() for p in folder.iterdir()})

    def test_concurrent_and_repeated_reviews_share_the_same_exclusion(self):
        for kind, request in [(k, "recover") for k in j.PREFIXES] + [(j.STAGED, "resume")]:
            with self.subTest(kind=kind, request=request):
                folder, data = self.copy(kind, prefix=1 if request == "resume" else None)
                if request == "recover":
                    simulate(data, False, [])
                    data["observation"]["objects"][3]["state"] = "exited"
                events = []
                self.assertFalse(continue_copy(folder, data, events, request))
                with ThreadPoolExecutor(max_workers=1) as pool:
                    with review.review_locked(folder, data, request=request, clock=lambda: NOW) as held:
                        self.assertTrue(held["next_check"].startswith("REVIEW_"))
                        other = pool.submit(self.read, folder, data, request).result(timeout=5)
                        self.assertEqual(other["reason"], "BUSY")
                        competing = pool.submit(continue_copy, folder, data, events, request, consent=True)
                        self.assertFalse(competing.result(timeout=5))
                self.assertEqual(events, [])
                self.assertTrue(continue_copy(folder, data, events, request, consent=True))
                self.assert_final(folder, data, events, "committed" if request == "resume" else "restored")
                self.assertEqual(len(events), 8 if request == "resume" else 7)

    def test_restart_loop_and_retained_ids_are_not_a_successful_switch(self):
        for kind in j.PREFIXES:
            folder, data = self.copy(kind)
            simulate(data, False, [])
            data["observation"]["objects"][2]["state"] = "restarting"
            self.assertEqual(self.read(folder, data)["next_check"], "STOP")
        folder, data = self.copy(j.V1)
        for obj in reversed(data["observation"]["objects"][2:]):
            obj["name"] = "/h371-retained-" + obj["id"]
            self.assertEqual(self.read(folder, data)["stage"], "return_unconfirmed")
        finish(folder, j.V1, "restored")
        self.assertEqual(self.read(folder, data)["next_check"], "AUDIT_ONLY")
