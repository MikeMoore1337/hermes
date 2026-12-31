"""Small first-parent history with a change reverted inside the range."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts import release_plan as planner


@unittest.skipUnless(shutil.which("git"), "git required")
class ReleasePlan(unittest.TestCase):
    def test_intermediate_changes_and_incomplete_inputs(self):
        with tempfile.TemporaryDirectory() as work:
            old = os.getcwd()
            os.chdir(work)
            try:
                planner.git("init", "-q")
                for name in planner.MODULES | planner.PANEL:
                    Path(name).mkdir()
                    Path(name, "module").write_text("baseline")

                def commit(contents):
                    Path("research_scout/module").write_text(contents)
                    planner.git("add", ".")
                    planner.git("-c", "user.name=Test", "-c", "user.email=t@example.invalid",
                                "commit", "-qm", contents)
                    return planner.git("rev-parse", "HEAD").decode().strip()

                first, second, third = map(commit, ("original", "changed", "original"))
                result = planner.plan(first, third, first)
                self.assertEqual([x["sha"] for x in result["steps"]], [second, third])
                self.assertFalse(result["reuse_authorized"])
                self.assertEqual(result["reserve_bytes"], 5 * 1024**3)
                self.assertEqual(planner.plan(first, third, second)["restart"], "full")
                for source in (third, "main", ""):
                    with self.assertRaises(ValueError):
                        planner.plan(source, second, first)
            finally:
                os.chdir(old)
