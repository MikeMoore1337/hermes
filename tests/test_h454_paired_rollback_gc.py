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


class HistoryProtectionTests(TestCase):
    def setUp(self):
        import hashlib
        import json
        import os
        from pathlib import Path
        import tempfile
        from types import SimpleNamespace
        from scripts import h371_pair_upgrade

        self.items, self.pins = fixture()
        self.slot = gc.RELAY + "-h454-personal-fixture-6-rollback"
        self.old = "f" * 64
        data = json.dumps({"inventory": {self.slot: [self.old]}}).encode()
        digest = hashlib.sha256(data).hexdigest()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.history = root / ("h371-reconciled-" + digest + ".json")
        (root / "pins.json").write_text(json.dumps(self.pins))
        (root / "approvals").mkdir()
        # CI runs unprivileged. Simulate root ownership only, keeping the real
        # descriptor, link, mode, digest and concurrent-change checks.
        original = os.fstat

        def owned(fd):
            st = original(fd)
            return SimpleNamespace(st_uid=0, **{
                k: getattr(st, k) for k in ("st_mode", "st_nlink", "st_size", "st_ino",
                                           "st_dev", "st_mtime_ns", "st_ctime_ns")})

        for mock in (patch.object(gc, "PIN_ROOT", root),
                     patch.object(gc, "APPROVAL_ROOT", root / "approvals"),
                     patch.object(h371_pair_upgrade, "HISTORY", digest),
                     patch.object(gc, "private_dir"), patch.object(gc.os, "fstat", owned)):
            mock.start()
            self.addCleanup(mock.stop)
        self.history.write_bytes(data)
        self.history.chmod(0o600)

    def test_history_protects_original_id_and_recreated_slot_only(self):
        pins, refs = gc.protected_refs()
        self.assertIn(self.old, refs)
        selected, complete = gc.plan(self.items, pins, refs, NOW)
        self.assertEqual(complete, 6)
        self.assertEqual([p["suffix"] for p in selected],
                         ["personal-fixture-5-rollback", "personal-fixture-4-rollback"])

    def test_missing_history_cannot_free_a_pair(self):
        self.history.unlink()
        with self.assertRaisesRegex(gc.Blocked, "H371_HISTORY_REQUIRED"):
            gc.protected_refs()

    def test_even_valid_json_with_changed_bytes_is_blocked(self):
        self.history.write_bytes(self.history.read_bytes() + b" ")
        with self.assertRaisesRegex(gc.Blocked, "H371_HISTORY_DIGEST"):
            gc.protected_refs()

    def test_history_does_not_resolve_pending_rollout(self):
        (self.history.parent / "capacity-1031-cutover.pending").touch()
        with self.assertRaisesRegex(gc.Blocked, "ROLLOUT_PENDING"):
            gc.protected_refs()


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
                     "native-status-rollback","personal-foo-candidate","other-rollback"):
            self.assertFalse(gc.in_scope(name), name)
        self.assertTrue(gc.in_scope("personal-new-release-rollback"))
        self.assertTrue(gc.in_scope("root-1021-rollback"))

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

    def test_opt_in_gc_uses_no_global_image_prune(self):
        with patch.object(h01.os,"geteuid",return_value=0), \
                patch.object(h01.socket,"gethostname",return_value=h01.TARGET_HOST), \
                patch.object(h01,"protected_identity",return_value=("ARCHIVED_VERIFIED","sha256:"+"c"*64)), \
                patch.object(gc,"load_policy",return_value=gc.EXPECTED_POLICY), \
                patch.object(gc,"run",return_value={"removed_pairs":1}) as pairs, \
                patch.object(h01.subprocess,"run",return_value=Mock(returncode=0)) as command:
            self.assertEqual(h01.run_gc(apply=True)["paired_gc"]["removed_pairs"],1)
            pairs.assert_called_once_with(apply=True)
            command.assert_called_once()
            self.assertEqual(command.call_args.args[0],h01.GC_JOBS[1][1])


    def test_pinned_tag_blocks_removal_even_without_a_container(self):
        image="sha256:"+"d"*64
        tag="hermes-brc-relay-eval:0123456789ab"
        import json
        with patch.object(gc,"docker",return_value=json.dumps([image,[tag],{}])) as command:
            self.assertFalse(gc.maybe_remove_image(image,{}, {tag}))
            command.assert_called_once()


class StorageProtectionTests(TestCase):
    def test_writable_root_and_unknown_data_mount_protect_pair(self):
        items,pins=fixture()
        items[gc.RELAY+"-h454-personal-fixture-6-rollback"]["readonly"]=False
        items[gc.RELAY+"-h454-personal-fixture-5-rollback"]["mount_targets"].append("/unknown")
        selected=[p["suffix"] for p in gc.plan(items,pins,set(),NOW)[0]]
        self.assertNotIn("personal-fixture-6-rollback",selected)
        self.assertNotIn("personal-fixture-5-rollback",selected)


class ApplyTests(TestCase):
    def execute(self, *, apply=True, fail_after_proxy=False):
        from contextlib import ExitStack, nullcontext
        from pathlib import Path
        import tempfile

        items,pins=fixture()
        for c in items.values():
            old=datetime.fromisoformat(c["finished"])
            c["finished"]=(datetime.now(timezone.utc)-(NOW-old)).isoformat()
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
            return target["id"]
        with ExitStack() as stack:
            for name,value in [("STATE",root),("load_policy",Mock(return_value=gc.EXPECTED_POLICY)),
                    ("locked",Mock(side_effect=lambda **kw:nullcontext())),
                    ("protected_refs",Mock(return_value=(pins,set()))),
                    ("inventory",Mock(side_effect=lambda:dict(items))),
                    ("pending",pending),("docker",docker),
                    ("maybe_remove_image",Mock(return_value=False))]:
                stack.enter_context(patch.object(gc,name,value))
            stack.enter_context(patch.object(gc.os,"geteuid",return_value=0))
            stack.enter_context(patch.object(gc.socket,"gethostname",return_value=gc.HOST))
            if fail_after_proxy:
                with self.assertRaisesRegex(gc.Blocked,"DOCKER_COMMAND_FAILED"):
                    gc.run(apply=True)
                self.assertTrue((root/"pending.json").is_file())
                before=len(commands)
                with self.assertRaisesRegex(gc.Blocked,"PREVIOUS_GC_INTERRUPTED"):
                    gc.run(apply=True)
                self.assertEqual(len(commands),before)
                self.assertIn(gc.RELAY+"-h454-personal-fixture-6-rollback",items)
                self.assertNotIn(gc.PROXY+"-h454-personal-fixture-6-rollback",items)
                return
            result=gc.run(apply=apply)
        self.assertIn(gc.RELAY,items)
        self.assertIn(gc.PROXY,items)
        if not apply:
            self.assertEqual(commands,[])
            self.assertEqual(markers,[])
            self.assertEqual(result["removed_pairs"],0)
        else:
            self.assertEqual(result["removed_pairs"],3)
            self.assertEqual(len(commands),6)
            self.assertEqual([x[2] for x in commands],[
                f"{n:064x}" for n in (16,6,15,5,14,4)])
            self.assertFalse((root/"pending.json").exists())
            self.assertEqual(len(markers),3)
            self.assertEqual(len(items),8)

    def test_apply_removes_proxy_before_relay_without_force(self):
        self.execute()

    def test_read_only_plan_never_writes_or_deletes(self):
        self.execute(apply=False)

    def test_partial_removal_stops_and_persists_marker(self):
        self.execute(fail_after_proxy=True)


class WrapperFailureTests(TestCase):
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
