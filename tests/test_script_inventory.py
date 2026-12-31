"""Offline inventory, including old imports that still guard the #297 recovery path."""
from pathlib import Path
import unittest
from unittest.mock import patch

from scripts import script_inventory as inv

SHA = "6a" * 20


def by_name(report):
    return {entry["path"]: entry for entry in report["entries"]}


class ScriptInventoryTests(unittest.TestCase):
    def test_scans_direct_calls_nested_relative_imports_and_patterns_without_execution(self):
        files = {
            "scripts/h01_agent.py": '"""Run the agent once."""\nraise RuntimeError("never run")',
            "scripts/ha2/probe.py": "from . import peer\n",
            "scripts/ha2/peer.py": "pass",
            "scripts/h454_other.py": "",
            "scripts/h454_unit.ps1": "",
            "deploy/agent.service": "ExecStart=/usr/bin/python3 -m scripts.h01_agent",
            ".github/workflows/test.yml": "  - 'scripts/h454_*.py'\n  run: pwsh scripts/h454_unit.ps1",
        }
        report = inv.inventory(SHA, files)
        self.assertEqual(report, inv.inventory(SHA, dict(reversed(list(files.items())))))
        self.assertEqual((report["total"], report["numbered"], report["h454"]), (5, 3, 2))
        rows = by_name(report)
        self.assertEqual(rows["scripts/h01_agent.py"]["basis"], "unit_call")
        self.assertEqual(rows["scripts/h01_agent.py"]["purpose"], "Run the agent once.")
        self.assertEqual(rows["scripts/ha2/peer.py"]["basis"], "source_import")
        self.assertEqual(rows["scripts/h454_unit.ps1"]["basis"], "ci_call")
        self.assertEqual(rows["scripts/h454_other.py"]["references"][0]["kind"], "pattern")
        self.assertEqual(rows["scripts/h454_other.py"]["category"], "unknown")
        self.assertFalse(report["exhaustive_consumers"])
        self.assertFalse(report["removal_authorized"])

    def test_no_hits_docs_and_tests_never_prove_unused_or_active(self):
        files = {"scripts/old.py": "", "scripts/new.py": "", "scripts/alone.py": "",
                 "docs/operations/old.md": "python3 -m scripts.old",
                 "tests/test_old.py": "from scripts import new",
                 "scripts/one.py": "# python3 scripts/alone.py",
                 "scripts/pair_rollback.py": ""}
        report = inv.inventory(SHA, files)
        self.assertEqual(sum(report["counts"].values()), 5)
        self.assertEqual(report["counts"]["retirement_candidate"], 0)
        self.assertEqual(report["counts"]["unknown"], 4)
        self.assertEqual(by_name(report)["scripts/pair_rollback.py"]["category"], "recovery")
        self.assertEqual(by_name(report)["scripts/one.py"]["references"], [])

    def test_shared_input_and_dotted_documentation_are_leads_not_calls(self):
        pin = "f1" * 32
        rows = by_name(inv.inventory(SHA, {
            "scripts/patch.py": f"SOURCE_SHA256 = '{pin}'",
            "scripts/overlay.py": f"PROCESS_SHA256 = '{pin}'",
            "docs/manual.md": "Use scripts.patch.apply() locally.",
        }))
        entry = rows["scripts/patch.py"]
        self.assertEqual(entry["category"], "unknown")
        self.assertEqual({r["kind"] for r in entry["references"]}, {"shared_pin", "mention"})
        self.assertNotIn(pin, str(rows))

    def test_actual_indirect_lock_and_recovery_paths_are_retained(self):
        chain = ["h297_staged_window", "h297_observer_rollout", "h853_recovery_window",
                 "h853_pair_plan", "h371_docker_host", "h454_stage1_pair_cutover"]
        paths = ["scripts/" + name + ".py" for name in chain]
        root = Path(__file__).resolve().parents[1]
        recovery = "scripts/h454_wss_native_status_evidence_rearm.py"
        guide = "docs/operations/h454-wss-restored-evidence-rearm.md"
        files = {path: (root / path).read_text(encoding="utf-8") for path in paths + [recovery, guide]}
        rows = by_name(inv.inventory(SHA, files))
        for caller, target in zip(paths, paths[1:]):
            self.assertIn((caller, "import"), [(r["path"], r["kind"]) for r in rows[target]["references"]])
        self.assertEqual(rows[paths[-1]]["category"], "compatibility")
        self.assertEqual(rows[recovery]["category"], "recovery")
        self.assertIn(guide, [r["path"] for r in rows[recovery]["references"]])

    @patch.object(inv, "_git")
    def test_only_exact_commits_and_complete_regular_scripts(self, git):
        for invalid in ("HEAD", "--help", SHA[:7], SHA + "^", SHA + "\n"):
            with self.assertRaises(ValueError):
                inv.snapshot(invalid)
        git.assert_not_called()
        git.return_value = b"tree\n"
        with self.assertRaises(ValueError):
            inv.snapshot(SHA)
        git.side_effect = [b"commit\n", b"120000 blob abcd 9\tscripts/link\0"]
        with self.assertRaises(ValueError):
            inv.snapshot(SHA)
        with self.assertRaises(ValueError):
            inv.inventory(SHA, {"scripts/a.py": ""}, ["scripts/b.bin"])

    @patch.object(inv, "_git")
    def test_batch_is_bound_to_commit_and_ignores_external_tree(self, git):
        oid = b"b" * 40
        listing = (b"100644 blob " + oid + b" 4\tscripts/f.py\0" +
                   b"160000 commit " + oid + b" -\tother\0")
        git.side_effect = [b"commit\n", listing, oid + b" blob 4\npass\n"]
        files, omitted = inv.snapshot(SHA)
        self.assertEqual((files, omitted), ({"scripts/f.py": "pass"}, ["other"]))
        self.assertEqual(git.call_args.kwargs["data"], oid + b"\n")
        git.side_effect = [b"commit\n", listing, oid + b" blob 4\npa"]
        with self.assertRaises(ValueError):
            inv.snapshot(SHA)


if __name__ == "__main__":
    unittest.main()
