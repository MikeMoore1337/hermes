"""Production-safe #294 hook into the EXISTING snapshot timer."""
import contextlib
import io
from pathlib import Path
import unittest
from unittest.mock import patch

from control_center import snapshot


class InfrastructureSnapshotTimerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("control_center.snapshot.collect_history", return_value={}))
        self.enterContext(patch("control_center.snapshot.collect_release", return_value={}))

    @patch("sys.argv", ["snapshot"])
    def test_diagnostics_write_failure_preserves_both_existing_outputs(self):
        stderr = io.StringIO()
        with patch.object(snapshot, "collect", return_value={"schema": 1}), \
                patch.object(snapshot, "save_snapshot", side_effect=[None, PermissionError("PRIVATE")]) as save, \
                patch.object(snapshot, "collect_host_metrics", return_value={"host": "hermes"}), \
                patch.object(snapshot, "save_host_metrics") as store, contextlib.redirect_stderr(stderr):
            snapshot.main()
        self.assertEqual(save.call_args_list[0].args[1], snapshot.DEFAULT_OUTPUT)
        self.assertEqual(save.call_args_list[1].args[1].name, "diagnostics.json")
        self.assertNotIn("PRIVATE", stderr.getvalue())
        store.assert_called_once_with({"host": "hermes"}, group="hermes-control")

    @patch("sys.argv", ["snapshot"])
    def test_disabled_diagnostics_do_not_read_private_inputs(self):
        with patch.dict("os.environ", HERMES_CC_DIAGNOSTICS="0"), \
                patch.object(snapshot, "collect", return_value={"schema": 1}), \
                patch.object(snapshot, "save_snapshot") as save, \
                patch.object(snapshot, "collect_host_metrics"), patch.object(snapshot, "save_host_metrics"):
            snapshot.main()
        snapshot.collect_history.assert_not_called()
        snapshot.collect_release.assert_not_called()
        save.assert_called_once_with({"schema": 1}, snapshot.DEFAULT_OUTPUT)

    @patch("sys.argv", ["snapshot", "--output", "/tmp/example-overview.json"])
    @patch("control_center.snapshot.save_host_metrics")
    @patch("control_center.snapshot.collect_host_metrics")
    @patch("control_center.snapshot.save_snapshot")
    @patch("control_center.snapshot.collect")
    def test_overview_first_and_local_hermes_saved(self, overview, save, collect, store):
        order = []
        overview.side_effect = lambda: {"schema": 1}
        save.side_effect = lambda data, path: order.append("overview" if data["schema"] == 1 else "diagnostics")
        collect.side_effect = lambda host: order.append("metrics") or {"host": host}
        store.side_effect = lambda snap, group: order.append("persist")
        snapshot.main()
        self.assertEqual(order, ["overview", "diagnostics", "metrics", "persist"])
        self.assertEqual(collect.call_args.args, ("hermes",))
        self.assertEqual(store.call_args.kwargs, {"group": "hermes-control"})
        self.assertEqual(save.call_args_list[0].args[1], Path("/tmp/example-overview.json"))
        self.assertEqual(save.call_args_list[1].args[1], Path("/tmp/diagnostics.json"))

    @patch("sys.argv", ["snapshot"])
    @patch("control_center.snapshot.save_host_metrics")
    @patch("control_center.snapshot.collect_host_metrics")
    @patch("control_center.snapshot.save_snapshot")
    @patch("control_center.snapshot.collect")
    def test_host_failure_does_not_break_overview(self, overview, save, collect, store):
        overview.return_value = {"schema": 1}
        collect.side_effect = OSError("private path /secret/DO-NOT-LOG")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            snapshot.main()
        self.assertEqual(save.call_count, 2)
        self.assertEqual(save.call_args_list[0].args, ({"schema": 1}, snapshot.DEFAULT_OUTPUT))
        self.assertEqual(save.call_args_list[1].args[0]["schema"], "hermes-evidence-v1")
        store.assert_not_called()
        self.assertIn("category=OSError", stderr.getvalue())
        self.assertNotIn("DO-NOT-LOG", stderr.getvalue())

    @patch("sys.argv", ["snapshot"])
    @patch("control_center.snapshot.save_host_metrics")
    @patch("control_center.snapshot.collect_host_metrics")
    @patch("control_center.snapshot.save_snapshot")
    @patch("control_center.snapshot.collect")
    def test_existing_overview_failure_is_not_masked(self, overview, save, collect, store):
        overview.return_value = {"schema": 1}
        save.side_effect = PermissionError("overview path denied")
        with self.assertRaises(PermissionError):
            snapshot.main()
        collect.assert_not_called()
        store.assert_not_called()


if __name__ == "__main__":
    unittest.main()
