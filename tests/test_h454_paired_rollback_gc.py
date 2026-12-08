"""Synthetic Docker inventory and retention policies. Never invoke real Docker."""
from datetime import datetime, timedelta, timezone
from unittest import TestCase
from unittest.mock import patch, Mock

from scripts import h454_paired_rollback_gc as gc
from scripts import h01_docker_gc_safe as h01

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


def container(name, n, *, running=False, network="bridge", age=4, restart="unless-stopped"):
    return {"name": name, "id": f"{n:064x}", "image": f"sha256:{n+1000:064x}",
            "status": "running" if running else "exited", "running": running,
            "restarting": False, "finished": (NOW-timedelta(days=age)).isoformat(),
            "restart": restart, "network": network, "pid": "", "ipc": "",
            "volumes": [], "links": [], "mounts": ["bind","bind"],
            "mount_targets": ["/state", "/run/h454/workspace-registry.json"],
            "labels": {}, "readonly": True, "health": None}


def fixture():
    relay = container(gc.RELAY, 900, running=True)
    proxy = container(gc.PROXY, 901, running=True, network="container:"+relay["id"])
    items = {c["name"]: c for c in (relay, proxy)}
    pins = {"relay_name": gc.RELAY, "sidecar_name": gc.PROXY,
            "relay_id": relay["id"], "sidecar_id": proxy["id"],
            "relay_image": relay["image"], "sidecar_image": proxy["image"]}
    for i, age in enumerate((1, 2, 3, 4, 5, 6), 1):
        suffix = f"personal-fixture-{i}-rollback"
        old = container(gc.RELAY+"-h454-"+suffix, i, age=age)
        side = container(gc.PROXY+"-h454-"+suffix, i+10, age=age, network="container:"+old["id"])
        items.update({c["name"]: c for c in (old, side)})
    return items, pins


def recovery_fixture():
    result = {}
    for index, (name, (cid, image, network)) in enumerate(gc.REQUIRED_RECOVERY_CONTAINERS.items(), 1):
        item = container(name, 10000 + index, network=network)
        item.update(id=cid, image=image)
        result[name] = item
    return result


class RecoveryAnchorTests(TestCase):
    def test_exact_stopped_anchors_and_images_are_required(self):
        items = recovery_fixture()
        refs = set(gc.CAPACITY_RECOVERY_ANCHORS | gc.CURRENT_CUTOVER_ANCHORS)
        gc.require_recovery_anchors(items, refs)
        name = next(iter(items))
        for field, value in (("id", "0" * 64), ("image", "sha256:" + "0" * 64),
                             ("status", "running"), ("running", True), ("restarting", True),
                             ("readonly", False), ("network", "bridge")):
            broken = {key: dict(item) for key, item in items.items()}
            broken[name][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(gc.Blocked, "RECOVERY_ANCHOR_DRIFT"):
                gc.require_recovery_anchors(broken, refs)
        broken = dict(items)
        del broken[name]
        with self.assertRaisesRegex(gc.Blocked, "RECOVERY_ANCHOR_DRIFT"):
            gc.require_recovery_anchors(broken, refs)
        with self.assertRaisesRegex(gc.Blocked, "RECOVERY_ANCHOR_UNPROTECTED"):
            gc.require_recovery_anchors(items, refs - {name})


class RetentionTests(TestCase):
    def selected(self, items, pins, refs=None):
        return [p["suffix"] for p in gc.plan(items, pins, refs or set(), NOW)[0]]

    def test_keep_three_and_delete_only_old_complete_pairs(self):
        items, pins = fixture()
        self.assertEqual(self.selected(items,pins), [
            "personal-fixture-6-rollback","personal-fixture-5-rollback","personal-fixture-4-rollback"])

    def test_pins_and_preservation_and_volume_prevent_deletion(self):
        items, pins = fixture()
        six = items[gc.RELAY+"-h454-personal-fixture-6-rollback"]
        items[gc.PROXY+"-h454-personal-fixture-5-rollback"]["labels"]["hermes.storage.preserve"]="true"
        items[gc.RELAY+"-h454-personal-fixture-4-rollback"]["mounts"].append("volume")
        self.assertEqual(self.selected(items,pins,{six["id"]}),[])

    def test_current_pin_mismatch_blocks_everything(self):
        items,pins=fixture()
        pins["relay_id"]="a"*64
        with self.assertRaisesRegex(gc.Blocked,"LIVE_PAIR_NOT_VERIFIED"):
            self.selected(items,pins)

    def test_third_party_namespace_dependency_protects_pair(self):
        items,pins=fixture()
        target=items[gc.RELAY+"-h454-personal-fixture-6-rollback"]
        extra=container("other-project",40,running=True,network="container:"+target["id"])
        items[extra["name"]]=extra
        self.assertNotIn("personal-fixture-6-rollback",self.selected(items,pins))

    def test_unknown_anchors_and_candidates_never_in_scope(self):
        for name in ("stage1-rollback","native3-v2-rollback","native3-rollback",
                     "native-status-rollback","personal-foo-candidate","other-rollback",
                     "personal-1035-rollback"):
            self.assertFalse(gc.in_scope(name), name)
        self.assertTrue(gc.in_scope("personal-new-release-rollback"))
        self.assertTrue(gc.in_scope("root-1021-rollback"))

    def test_capacity_history_pair_is_not_selected_even_without_pin_reference(self):
        items, pins = fixture()
        for prefix in (gc.RELAY, gc.PROXY):
            old_name = prefix + "-h454-personal-fixture-6-rollback"
            new_name = prefix + "-h454-personal-1035-rollback"
            item = items.pop(old_name)
            item["name"] = new_name
            items[new_name] = item
        self.assertNotIn("personal-1035-rollback", self.selected(items, pins))

    def test_shared_image_pin_does_not_prevent_retiring_unpinned_objects(self):
        items,pins=fixture()
        c=items[gc.PROXY+"-h454-personal-fixture-6-rollback"]
        self.assertIn("personal-fixture-6-rollback",self.selected(items,pins,{c["image"][7:]}))

    def test_unmatched_and_wrong_proxy_network_are_not_eligible(self):
        items,pins=fixture()
        del items[gc.PROXY+"-h454-personal-fixture-6-rollback"]
        items[gc.PROXY+"-h454-personal-fixture-5-rollback"]["network"]="container:"+pins["relay_id"]
        found=self.selected(items,pins)
        self.assertNotIn("personal-fixture-6-rollback",found)
        self.assertNotIn("personal-fixture-5-rollback",found)

    def test_recent_pairs_not_deleted_even_if_more_than_three(self):
        items,pins=fixture()
        for c in items.values():
            c["finished"]=(NOW-timedelta(hours=48)).isoformat()
        self.assertEqual(self.selected(items,pins),[])


class ImageTests(TestCase):
    def test_expired_scheduled_scope_refuses_before_exact_image_removal(self):
        image = "sha256:" + "a" * 64
        with patch.object(gc, "docker", return_value='["' + image + '",[],{}]') as command:
            guard = Mock(side_effect=h01.GCBlocked("scheduled_approval_outside_window"))
            with self.assertRaisesRegex(h01.GCBlocked, "scheduled_approval_outside_window"):
                gc.maybe_remove_image(image, {}, set(), before_delete=guard)
        command.assert_called_once_with("image", "inspect", "--format", gc.IMAGE_FORMAT, image)
        guard.assert_called_once_with()

    def test_exact_unreferenced_hermes_image_only(self):
        image="sha256:"+"a"*64
        with patch.object(gc,"docker",side_effect=[
            '["'+image+'",["hermes-brc-relay-eval:0123456789ab"],{}]', "removed"]) as command:
            self.assertTrue(gc.maybe_remove_image(image,{},set()))
            self.assertEqual(command.call_args.args,("image","rm","--no-prune",image))

    def test_shared_or_pinned_image_not_inspected_or_removed(self):
        items,pins=fixture()
        image=items[gc.RELAY]["image"]
        with patch.object(gc,"docker") as command:
            self.assertFalse(gc.maybe_remove_image(image,items,set()))
            self.assertFalse(gc.maybe_remove_image(image,{}, {image[7:]}))
            command.assert_not_called()

    def test_foreign_tags_and_protected_labels_never_removed(self):
        image="sha256:"+"b"*64
        for tags,labels in [
            (["postgres:17"],{}), (["hermes-brc-relay-eval:0123456789ab","other:latest"],{}),
            (["hermes-brc-relay-eval:0123456789ab"],{"hermes.native.tool.policy":"bounded-v0222"})
        ]:
            import json
            with patch.object(gc,"docker",return_value=json.dumps([image,tags,labels])) as command:
                self.assertFalse(gc.maybe_remove_image(image,{},set()))
                command.assert_called_once()

    def test_opt_in_gc_uses_no_global_image_or_builder_prune(self):
        with patch.object(h01.os,"geteuid",return_value=0), \
                patch.object(h01.socket,"gethostname",return_value=h01.TARGET_HOST), \
                patch.object(h01,"protected_identity",return_value=("ARCHIVED_VERIFIED","sha256:"+"c"*64)), \
                patch.object(gc,"load_policy",return_value=gc.EXPECTED_POLICY), \
                patch.object(gc,"run",return_value={"removed_pairs":1}) as pairs, \
                patch.object(h01.subprocess,"run",return_value=Mock(returncode=0)) as command:
            self.assertEqual(h01.run_gc(apply=True)["paired_gc"]["removed_pairs"],1)
            pairs.assert_called_once_with(apply=True)
            command.assert_not_called()

    def test_h01_wrapper_forwards_exact_approved_pair(self):
        items, pins = fixture()
        candidates, _ = gc.plan(items, pins, set(), NOW)
        approved = [gc.pair_identity(candidates[0])]
        with patch.object(h01.os, "geteuid", return_value=0), \
                patch.object(h01.socket, "gethostname", return_value=h01.TARGET_HOST), \
                patch.object(h01, "protected_identity", return_value=("VERIFIED", "sha256:" + "c" * 64)), \
                patch.object(gc, "require_no_host_cutover_pending"), \
                patch.object(gc, "load_policy", return_value=gc.EXPECTED_POLICY), \
                patch.object(gc, "run", return_value={"removed_pairs": 1}) as pairs:
            self.assertEqual(h01.run_gc(apply=True, approved_pairs=approved)["status"], "GC_PASS")
        pairs.assert_called_once_with(apply=True, approved_pairs=approved)

    def test_h01_wrapper_rejects_unscoped_paired_apply(self):
        with patch.object(h01.os, "geteuid", return_value=0), \
                patch.object(h01.socket, "gethostname", return_value=h01.TARGET_HOST), \
                patch.object(h01, "protected_identity", return_value=("VERIFIED", "sha256:" + "c" * 64)), \
                patch.object(gc, "require_no_host_cutover_pending"), \
                patch.object(gc, "load_policy", return_value=gc.EXPECTED_POLICY), \
                patch.object(gc, "docker") as docker:
            with self.assertRaisesRegex(h01.GCBlocked, "paired_gc_exact_approval_required"):
                h01.run_gc(apply=True)
        docker.assert_not_called()

    def test_h01_cli_preserves_all_five_approved_identity_fields(self):
        import contextlib
        import io
        items, pins = fixture()
        candidates, _ = gc.plan(items, pins, set(), NOW)
        approved = gc.pair_identity(candidates[0])
        argv = ["h01-gc", "--apply", "--approved-pair", *approved]
        with patch("sys.argv", argv), \
                patch.object(h01, "run_gc", return_value={"status": "GC_PASS"}) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(h01.main(), 0)
        run.assert_called_once_with(apply=True, approved_pairs=[list(approved)])


    def test_pinned_tag_blocks_removal_even_without_a_container(self):
        image="sha256:"+"d"*64
        tag="hermes-brc-relay-eval:0123456789ab"
        import json
        with patch.object(gc,"docker",return_value=json.dumps([image,[tag],{}])) as command:
            self.assertFalse(gc.maybe_remove_image(image,{}, {tag}))
            command.assert_called_once()


class ApprovalScopeTests(TestCase):
    def test_paired_cli_never_bypasses_h01_wrapper_for_apply(self):
        import contextlib
        import io
        output = io.StringIO()
        with patch.object(gc.sys, "argv", ["gc", "--apply"]), \
                patch.object(gc, "run") as run, contextlib.redirect_stdout(output):
            self.assertEqual(gc.main(), 2)
        run.assert_not_called()
        self.assertIn('"reason": "H01_WRAPPER_REQUIRED"', output.getvalue())

    def test_apply_requires_exact_scope_before_policy_or_docker(self):
        with patch.object(gc.os, "geteuid", return_value=0), \
                patch.object(gc.socket, "gethostname", return_value=gc.HOST), \
                patch.object(gc, "load_policy") as policy, patch.object(gc, "docker") as docker:
            with self.assertRaisesRegex(gc.Blocked, "EXACT_APPROVAL_REQUIRED"):
                gc.run(apply=True)
        policy.assert_not_called()
        docker.assert_not_called()

    def test_exact_subset_and_changed_or_duplicate_identity(self):
        items, pins = fixture()
        candidates, _ = gc.plan(items, pins, set(), NOW)
        first = gc.pair_identity(candidates[0])
        self.assertEqual(gc.select_approved(candidates, [first]), [candidates[0]])
        changed = list(first)
        changed[1] = "a" * 64
        with self.assertRaisesRegex(gc.Blocked, "APPROVAL_SCOPE_DRIFT"):
            gc.select_approved(candidates, [changed])
        with self.assertRaisesRegex(gc.Blocked, "APPROVAL_SCOPE_INVALID"):
            gc.select_approved(candidates, [first, first])
        with self.assertRaisesRegex(gc.Blocked, "APPROVAL_SCOPE_INVALID"):
            gc.select_approved(candidates, [])
        recent_relay = items[gc.RELAY + "-h454-personal-fixture-1-rollback"]
        recent_proxy = items[gc.PROXY + "-h454-personal-fixture-1-rollback"]
        recent = ("personal-fixture-1-rollback", recent_relay["id"], recent_proxy["id"],
                  recent_relay["image"], recent_proxy["image"])
        with self.assertRaisesRegex(gc.Blocked, "APPROVAL_SCOPE_DRIFT"):
            gc.select_approved(candidates, [recent])


class StorageProtectionTests(TestCase):
    def test_writable_root_and_unknown_data_mount_protect_pair(self):
        items,pins=fixture()
        items[gc.RELAY+"-h454-personal-fixture-6-rollback"]["readonly"]=False
        items[gc.RELAY+"-h454-personal-fixture-5-rollback"]["mount_targets"].append("/unknown")
        selected=[p["suffix"] for p in gc.plan(items,pins,set(),NOW)[0]]
        self.assertNotIn("personal-fixture-6-rollback",selected)
        self.assertNotIn("personal-fixture-5-rollback",selected)


class ApplyTests(TestCase):
    def execute(self, *, apply=True, fail_after_proxy=False, approved_count=None, scope_drift=False,
                anchor_drift_after_proxy=False):
        from contextlib import ExitStack, nullcontext
        from pathlib import Path
        import tempfile

        items,pins=fixture()
        items.update(recovery_fixture())
        for c in items.values():
            old=datetime.fromisoformat(c["finished"])
            c["finished"]=(datetime.now(timezone.utc)-(NOW-old)).isoformat()
        refs = set(gc.CAPACITY_RECOVERY_ANCHORS | gc.CURRENT_CUTOVER_ANCHORS)
        candidates, _ = gc.plan(items, pins, refs, datetime.now(timezone.utc))
        approved = [gc.pair_identity(pair) for pair in candidates[:approved_count]]
        if scope_drift:
            last = list(approved[-1])
            last[1] = "a" * 64
            approved[-1] = tuple(last)
        commands=[]
        markers=[]
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name)
        def pending(pair):
            marker=root/"pending.json"
            with marker.open("x") as stream:
                stream.write(pair["suffix"])
            markers.append(marker)
            return marker
        def docker(*args, **kwargs):
            commands.append(args)
            self.assertEqual(args[:2],("container","rm"))
            self.assertEqual(len(args),3)
            target=next(c for c in items.values() if c["id"]==args[2])
            self.assertFalse(target["running"])
            if fail_after_proxy and target["name"].startswith(gc.RELAY+"-h454-"):
                raise gc.Blocked("DOCKER_COMMAND_FAILED")
            del items[target["name"]]
            if anchor_drift_after_proxy and target["name"].startswith(gc.PROXY+"-h454-"):
                del items[next(iter(gc.REQUIRED_RECOVERY_CONTAINERS))]
            return target["id"]
        with ExitStack() as stack:
            for name,value in [("STATE",root),("load_policy",Mock(return_value=gc.EXPECTED_POLICY)),
                    ("locked",Mock(side_effect=lambda **kw:nullcontext())),
                    ("protected_refs",Mock(return_value=(pins,refs))),
                    ("inventory",Mock(side_effect=lambda:dict(items))),
                    ("pending",pending),("docker",docker),
                    ("maybe_remove_image",Mock(return_value=False))]:
                stack.enter_context(patch.object(gc,name,value))
            stack.enter_context(patch.object(gc.os,"geteuid",return_value=0))
            stack.enter_context(patch.object(gc.socket,"gethostname",return_value=gc.HOST))
            if scope_drift:
                with self.assertRaisesRegex(gc.Blocked, "APPROVAL_SCOPE_DRIFT"):
                    gc.run(apply=True, approved_pairs=approved)
                self.assertEqual(commands, [])
                self.assertEqual(markers, [])
                return
            if fail_after_proxy:
                with self.assertRaisesRegex(gc.Blocked,"DOCKER_COMMAND_FAILED"):
                    gc.run(apply=True, approved_pairs=approved)
                self.assertTrue((root/"pending.json").is_file())
                before=len(commands)
                with self.assertRaisesRegex(gc.Blocked,"PREVIOUS_GC_INTERRUPTED"):
                    gc.run(apply=True, approved_pairs=approved)
                self.assertEqual(len(commands),before)
                self.assertIn(gc.RELAY+"-h454-personal-fixture-6-rollback",items)
                self.assertNotIn(gc.PROXY+"-h454-personal-fixture-6-rollback",items)
                return
            if anchor_drift_after_proxy:
                with self.assertRaisesRegex(gc.Blocked, "RECOVERY_ANCHOR_DRIFT"):
                    gc.run(apply=True, approved_pairs=approved)
                self.assertEqual(len(commands), 1)
                self.assertTrue((root/"pending.json").is_file())
                return
            result=gc.run(apply=apply, approved_pairs=approved if apply else None)
        self.assertIn(gc.RELAY,items)
        self.assertIn(gc.PROXY,items)
        if not apply:
            self.assertEqual(commands,[])
            self.assertEqual(markers,[])
            self.assertEqual(result["removed_pairs"],0)
            self.assertEqual(result["candidate_identities"], [gc.pair_identity(pair) for pair in candidates])
        else:
            count = len(approved)
            self.assertEqual(result["removed_pairs"],count)
            self.assertEqual(len(commands),2*count)
            self.assertEqual([x[2] for x in commands],[
                f"{n:064x}" for n in (16,6,15,5,14,4)][:2*count])
            self.assertFalse((root/"pending.json").exists())
            self.assertEqual(len(markers),count)
            self.assertEqual(len(items),19-2*count)

    def test_apply_removes_proxy_before_relay_without_force(self):
        self.execute()

    def test_apply_retains_unapproved_pairs(self):
        self.execute(approved_count=1)

    def test_one_changed_approved_pair_blocks_before_any_removal(self):
        self.execute(scope_drift=True)

    def test_read_only_plan_never_writes_or_deletes(self):
        self.execute(apply=False)

    def test_partial_removal_stops_and_persists_marker(self):
        self.execute(fail_after_proxy=True)

    def test_anchor_drift_after_proxy_removal_blocks_relay_and_keeps_journal(self):
        self.execute(anchor_drift_after_proxy=True)


class WrapperFailureTests(TestCase):
    def test_capacity_marker_blocks_protected_refs_even_without_host_markers(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            root = Path(directory)
            pins = root / "pins"
            approvals = root / "approvals"
            pins.mkdir()
            approvals.mkdir()
            (pins / "capacity-1031-cutover.pending").write_bytes(b"CAPACITY_1031\n")
            with patch.object(gc, "PIN_ROOT", pins), \
                    patch.object(gc, "APPROVAL_ROOT", approvals), \
                    patch.object(gc, "private_dir"), \
                    patch.object(gc, "require_no_host_cutover_pending"):
                with self.assertRaisesRegex(gc.Blocked, "^ROLLOUT_PENDING$"):
                    gc.protected_refs()

    def test_paired_apply_does_not_prune_shared_builder_or_images(self):
        report = {"status": "APPLIED", "removed_pairs": 1}
        with patch.object(h01.os, "geteuid", return_value=0), \
                patch.object(h01.socket, "gethostname", return_value=h01.TARGET_HOST), \
                patch.object(h01, "protected_identity", return_value=("ARCHIVED_VERIFIED", "sha256:" + "c" * 64)) as pin, \
                patch.object(gc, "load_policy", return_value=gc.EXPECTED_POLICY), \
                patch.object(gc, "run", return_value=report) as paired, \
                patch.object(h01.subprocess, "run") as child:
            result = h01.run_gc(apply=True)
        self.assertEqual(result["paired_gc"], report)
        self.assertEqual(result["status"], "GC_PASS")
        self.assertEqual(pin.call_count, 2)
        paired.assert_called_once_with(apply=True)
        child.assert_not_called()

    def test_pair_refusal_is_reported_without_builder_or_image_prune(self):
        with patch.object(h01.os,"geteuid",return_value=0), \
                patch.object(h01.socket,"gethostname",return_value=h01.TARGET_HOST), \
                patch.object(h01,"protected_identity",return_value=("ARCHIVED_VERIFIED","sha256:"+"c"*64)), \
                patch.object(gc,"load_policy",return_value=gc.EXPECTED_POLICY), \
                patch.object(gc,"run",side_effect=gc.Blocked("ROLLOUT_PENDING")), \
                patch.object(h01.subprocess,"run") as child:
            with self.assertRaisesRegex(h01.GCBlocked,"paired_gc_rollout_pending"):
                h01.run_gc(apply=True)
            child.assert_not_called()


class DockerInventoryTests(TestCase):
    def test_inventory_accepts_healthless_and_healthchecked_containers(self):
        import json
        items,pins=fixture()
        names=(gc.RELAY,gc.PROXY)
        rows=[]
        for name in names:
            c=items[name]
            health="healthy" if name==gc.RELAY else None
            rows.append(json.dumps([c["id"],"/"+name,c["image"],c["status"],
                c["running"],c["restarting"],c["finished"],c["restart"],
                c["network"],c["pid"],c["ipc"],c["volumes"],c["links"],
                [{"Type":"bind","Destination":p} for p in c["mount_targets"]],
                c["labels"],c["readonly"],health]))
        ids=[items[name]["id"] for name in names]
        with patch.object(gc,"docker",side_effect=["\n".join(ids),"\n".join(rows)]) as command:
            actual=gc.inventory()
        self.assertIn('{{with index .State "Health"}}',command.call_args.args[3])
        self.assertNotIn(".State.Health",command.call_args.args[3])
        self.assertIsNone(actual[gc.PROXY]["health"])
        self.assertEqual(actual[gc.RELAY]["health"],"healthy")
        self.assertEqual(gc.live_pair(actual,pins),tuple(ids))
        actual[gc.RELAY]["health"]="unhealthy"
        with self.assertRaisesRegex(gc.Blocked,"LIVE_PAIR_NOT_VERIFIED"):
            gc.live_pair(actual,pins)
