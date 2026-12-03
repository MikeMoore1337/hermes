"""Offline contracts for the owner-scoped personal session setting."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

from device_fabric.personal_session_settings import PersonalSessionSettings, SettingsConflict, SettingsDenied
from device_fabric.personal_replay import PersonalReplay
from scripts.h1063_personal_settings_rollback_guard import RollbackDenied, rehearse_v4


class PersonalSessionSettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='h1063-settings-')
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name).resolve()
        self.device = 'h454-win-personal-' + 'a' * 32
        self.replay = PersonalReplay(self.directory, create=True)

    def store(self):
        return PersonalSessionSettings(self.directory, self.device,
                                       marker_exists=self.replay.contains, marker_claim=self.replay.claim)

    def test_persist_change_and_restore_after_restart_with_private_audit(self):
        store = self.store()
        self.assertEqual(store.read(), {'revision': 0, 'max_calls_per_connection': 64,
                                        'previous_max_calls_per_connection': None})
        changed = store.set_max_calls(expected_revision=0, value=4, request_id='synthetic-request-1')
        self.assertEqual(changed, {'revision': 1, 'max_calls_per_connection': 4,
                                   'previous_max_calls_per_connection': 64})
        restarted = self.store()
        self.assertEqual(restarted.read(), {'revision': 1, 'max_calls_per_connection': 4,
                                            'previous_max_calls_per_connection': 64})
        restored = restarted.set_max_calls(expected_revision=1, value=64, request_id='synthetic-request-2')
        self.assertEqual(restored['previous_max_calls_per_connection'], 4)
        self.assertEqual(self.store().read(), {'revision': 2, 'max_calls_per_connection': 64,
                                               'previous_max_calls_per_connection': 4})
        self.assertNotIn(b'synthetic-request', store.path.read_bytes())
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('SELECT revision,old_value,new_value FROM changes ORDER BY revision').fetchall(),
                             [(1, 64, 4), (2, 4, 64)])

    def test_stale_revision_and_duplicate_request_cannot_apply_twice(self):
        store = self.store()
        store.set_max_calls(expected_revision=0, value=5, request_id='request-1')
        with self.assertRaises(SettingsConflict):
            store.set_max_calls(expected_revision=0, value=5, request_id='request-1')
        with self.assertRaises(SettingsDenied):
            store.set_max_calls(expected_revision=1, value=6, request_id='request-1')
        self.assertEqual(store.read(), {'revision': 1, 'max_calls_per_connection': 5,
                                        'previous_max_calls_per_connection': 64})

    def test_simultaneous_updates_with_same_revision_have_one_winner(self):
        first, second = self.store(), self.store()
        def update(item):
            store, value = item
            try:
                return store.set_max_calls(expected_revision=0, value=value, request_id='request-' + str(value))
            except SettingsConflict:
                return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(update, [(first, 2), (second, 3)]))
        self.assertEqual(sum(result == 'conflict' for result in outcomes), 1)
        self.assertIn(first.read()['max_calls_per_connection'], (2, 3))
        self.assertEqual(first.read()['revision'], 1)

    def test_invalid_values_and_wrong_device_are_refused(self):
        store = self.store()
        for value in (0, 65, True, 1.5, '5'):
            with self.subTest(value=value), self.assertRaises(SettingsDenied):
                store.set_max_calls(expected_revision=0, value=value, request_id='request-1')
        with self.assertRaises(SettingsDenied):
            store.set_max_calls(expected_revision=True, value=2, request_id='request-1')
        with self.assertRaises(SettingsDenied):
            store.set_max_calls(expected_revision=0, value=2, request_id='request\n')
        with self.assertRaises(SettingsDenied):
            PersonalSessionSettings(self.directory, 'different-device',
                                    marker_exists=self.replay.contains, marker_claim=self.replay.claim)
        self.assertEqual(store.read(), {'revision': 0, 'max_calls_per_connection': 64,
                                        'previous_max_calls_per_connection': None})

    def test_committed_update_survives_process_exit_without_response(self):
        store = self.store()
        code = ('import os,sys; from pathlib import Path; from device_fabric.personal_replay import PersonalReplay; '
                'from device_fabric.personal_session_settings import PersonalSessionSettings; '
                'j=PersonalReplay(Path(sys.argv[1])); '
                's=PersonalSessionSettings(Path(sys.argv[1]),sys.argv[2],marker_exists=j.contains,marker_claim=j.claim); '
                's.set_max_calls(expected_revision=0,value=7,request_id="lost-response"); os._exit(17)')
        child = subprocess.run([sys.executable, '-B', '-c', code, str(self.directory), self.device],
                               capture_output=True, timeout=15)
        self.assertEqual(child.returncode, 17, child.stderr.decode(errors='replace'))
        self.assertEqual(store.read(), {'revision': 1, 'max_calls_per_connection': 7,
                                        'previous_max_calls_per_connection': 64})
        with self.assertRaises(SettingsConflict):
            store.set_max_calls(expected_revision=0, value=7, request_id='lost-response')

    def test_interrupted_uncommitted_update_recovers_previous_version(self):
        store=self.store()
        code=('import os,sqlite3,sys; db=sqlite3.connect(sys.argv[1],isolation_level=None); '
              'db.execute("PRAGMA synchronous=FULL"); db.execute("BEGIN IMMEDIATE"); '
              'db.execute("UPDATE settings SET revision=1,max_calls=2 WHERE id=1"); '
              'db.execute("INSERT INTO changes VALUES (1,64,2,?,1)",(bytes(32),)); os._exit(19)')
        child=subprocess.run([sys.executable,'-B','-c',code,str(store.path)],capture_output=True,timeout=15)
        self.assertEqual(child.returncode,19,child.stderr.decode(errors='replace'))
        reopened=self.store()
        self.assertEqual(reopened.read(),{'revision':0,'max_calls_per_connection':64,
                                          'previous_max_calls_per_connection':None})

    def test_hardlinked_database_and_corrupt_schema_are_refused(self):
        store = self.store()
        link = self.directory / 'additional-hardlink'
        os.link(store.path, link)
        with self.assertRaises(SettingsDenied):
            store.read()
        link.unlink()
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('CREATE TABLE unexpected (value TEXT)')
            db.commit()
        with self.assertRaises(SettingsDenied):
            self.store()

    def test_history_is_bounded_and_inconsistent_history_is_refused(self):
        store = self.store()
        for revision in range(130):
            store.set_max_calls(expected_revision=revision, value=(revision % 63) + 1,
                                request_id='request-' + str(revision))
        self.assertEqual(store.read()['revision'], 130)
        with closing(sqlite3.connect(store.path)) as db:
            rows = db.execute('SELECT revision FROM changes ORDER BY revision').fetchall()
            self.assertEqual(len(rows),128)
            self.assertEqual(rows[0],(3,))
            db.execute('UPDATE changes SET old_value=99 WHERE revision=3')
            db.commit()
        with self.assertRaises(SettingsDenied):
            store.read()

    def test_unversioned_change_is_refused(self):
        store = self.store()
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('UPDATE settings SET max_calls=2 WHERE id=1')
            db.commit()
        with self.assertRaises(SettingsDenied):
            store.read()

    def test_missing_provisioned_store_is_never_reinitialized_to_default(self):
        store = self.store()
        store.set_max_calls(expected_revision=0,value=2,request_id='request-1')
        store.path.unlink()
        with self.assertRaises(SettingsDenied):
            self.store()
        self.assertFalse(store.path.exists())

    def test_existing_unprovisioned_file_is_not_adopted(self):
        from device_fabric.personal_session_settings import PROVISION_MARKER
        foreign = self.directory/'worker-session-settings.sqlite3'
        foreign.write_bytes(b'unknown')
        for _ in range(2):
            with self.assertRaises(SettingsDenied):
                self.store()
            self.assertFalse(self.replay.contains(PROVISION_MARKER))
            self.assertEqual(foreign.read_bytes(),b'unknown')

    def test_interrupted_first_provision_fails_closed_on_restart(self):
        from device_fabric.personal_session_settings import PROVISION_MARKER
        target=self.directory/'worker-session-settings.sqlite3'
        original_open=os.open
        def fail_settings(path,*args,**kwargs):
            if Path(path) == target:
                raise OSError('synthetic interruption')
            return original_open(path,*args,**kwargs)
        with patch('device_fabric.personal_session_settings.os.open',side_effect=fail_settings):
            with self.assertRaises(SettingsDenied):
                self.store()
        self.assertTrue(self.replay.contains(PROVISION_MARKER))
        self.assertFalse(target.exists())
        with self.assertRaises(SettingsDenied):
            self.store()
        self.assertFalse(target.exists())

    def test_idle_limit_persists_is_versioned_and_independent(self):
        store = self.store()
        self.assertEqual(store.read_idle(), {'revision':0,'idle_receive_timeout_seconds':50,
                                            'previous_idle_receive_timeout_seconds':None})
        changed = store.set_idle(expected_revision=0,value=10,request_id='idle-1')
        self.assertEqual(changed, {'revision':1,'idle_receive_timeout_seconds':10,
                                   'previous_idle_receive_timeout_seconds':50})
        store.set_max_calls(expected_revision=0,value=4,request_id='calls-1')
        restarted = self.store()
        self.assertEqual(restarted.read_idle(), changed)
        self.assertEqual(restarted.read()['max_calls_per_connection'],4)
        with self.assertRaises(SettingsConflict):
            restarted.set_idle(expected_revision=0,value=9,request_id='idle-2')
        with self.assertRaises(SettingsDenied):
            restarted.set_idle(expected_revision=1,value=9,request_id='calls-1')
        with self.assertRaises(SettingsDenied):
            restarted.set_max_calls(expected_revision=1,value=9,request_id='idle-1')
        for value in (0,4,51,True,1.5,'10'):
            with self.subTest(value=value), self.assertRaises(SettingsDenied):
                restarted.set_idle(expected_revision=1,value=value,request_id='idle-3')
        restored=restarted.set_idle(expected_revision=1,value=50,request_id='idle-restore')
        self.assertEqual(restored['previous_idle_receive_timeout_seconds'],10)
        self.assertEqual(self.store().read_idle(),restored)

    def test_result_limit_is_versioned_and_survives_restart(self):
        store=self.store()
        self.assertEqual(store.read_result(),{'revision':0,'max_tool_result_bytes':1048576,
                                              'previous_max_tool_result_bytes':None})
        changed=store.set_result(expected_revision=0,value=16384,request_id='result-1')
        self.assertEqual(self.store().read_result(),changed)
        with self.assertRaises(SettingsConflict):
            store.set_result(expected_revision=0,value=8192,request_id='result-2')
        with self.assertRaises(SettingsDenied):
            store.set_idle(expected_revision=0,value=10,request_id='result-1')
        with self.assertRaises(SettingsDenied):
            store.set_result(expected_revision=1,value=8192,request_id='result-1')
        for value in (8191,1048577,True,1.5,'8192'):
            with self.subTest(value=value), self.assertRaises(SettingsDenied):
                store.set_result(expected_revision=1,value=value,request_id='result-3')
        restored=store.set_result(expected_revision=1,value=1048576,request_id='result-restore')
        self.assertEqual(restored['previous_max_tool_result_bytes'],16384)
        self.assertEqual(self.store().read_result(),restored)

    def test_request_limit_is_versioned_and_survives_restart(self):
        store=self.store()
        self.assertEqual(store.read_request(),{'revision':0,'max_tool_request_bytes':1048576,
                                               'previous_max_tool_request_bytes':None})
        changed=store.set_request(expected_revision=0,value=16384,request_id='request-limit-1')
        self.assertEqual(self.store().read_request(),changed)
        with self.assertRaises(SettingsConflict):
            store.set_request(expected_revision=0,value=8192,request_id='request-limit-2')
        with self.assertRaises(SettingsDenied):
            store.set_result(expected_revision=0,value=8192,request_id='request-limit-1')
        with self.assertRaises(SettingsDenied):
            store.set_request(expected_revision=1,value=8192,request_id='request-limit-1')
        for value in (8191,1048577,True,1.5,'8192'):
            with self.subTest(value=value), self.assertRaises(SettingsDenied):
                store.set_request(expected_revision=1,value=value,request_id='request-limit-3')
        restored=store.set_request(expected_revision=1,value=1048576,request_id='request-limit-restore')
        self.assertEqual(restored['previous_max_tool_request_bytes'],16384)
        self.assertEqual(self.store().read_request(),restored)

    def test_terminal_limit_is_versioned_and_restorable(self):
        store=self.store()
        self.assertEqual(store.read_terminal(),{'revision':0,'max_terminal_sessions':8,
                                                'previous_max_terminal_sessions':None})
        changed=store.set_terminal(expected_revision=0,value=2,request_id='terminal-limit-1')
        self.assertEqual(self.store().read_terminal(),changed)
        with self.assertRaises(SettingsConflict):
            store.set_terminal(expected_revision=0,value=1,request_id='terminal-limit-conflict')
        with self.assertRaises(SettingsDenied):
            store.set_request(expected_revision=0,value=8192,request_id='terminal-limit-1')
        with self.assertRaises(SettingsDenied):
            store.set_terminal(expected_revision=1,value=1,request_id='terminal-limit-1')
        for value in (0,9,True,1.5,'1'):
            with self.subTest(value=value), self.assertRaises(SettingsDenied):
                store.set_terminal(expected_revision=1,value=value,request_id='terminal-limit-invalid')
        restored=store.set_terminal(expected_revision=1,value=8,request_id='terminal-limit-restore')
        self.assertEqual(restored['previous_max_terminal_sessions'],2)
        self.assertEqual(self.store().read_terminal(),restored)

    def test_v4_migration_preserves_request_limit_and_rejects_bad_state(self):
        store=self.store()
        store.set_request(expected_revision=0,value=8192,request_id='request-prior')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('PRAGMA user_version=4')
            db.commit()
        migrated=self.store()
        self.assertEqual(migrated.read_request()['max_tool_request_bytes'],8192)
        self.assertEqual(migrated.read_terminal()['max_terminal_sessions'],8)
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(5,))
            with self.assertRaises(ValueError):
                migrated._validate(db,version=4)
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('PRAGMA user_version=4')
            db.execute('UPDATE request_changes SET old_value=1')
            db.commit()
        with self.assertRaises(SettingsDenied):
            self.store()
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(4,))
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='terminal_settings'").fetchone())

    def test_v4_rollback_rehearsal_preserves_narrowed_request_and_replay_copies(self):
        store = self.store()
        self.assertTrue(self.replay.claim('request-prior'))
        store.set_request(expected_revision=0, value=8192, request_id='request-prior')
        originals = {path: path.read_bytes() for path in (store.path, self.replay.path)}

        rehearse_v4(self.directory, self.device)

        self.assertEqual(originals, {path: path.read_bytes() for path in originals})
        self.assertEqual(store.read_request()['max_tool_request_bytes'], 8192)
        self.assertFalse(self.replay.claim('request-prior'))
        with self.assertRaisesRegex(RollbackDenied, 'rollback_copy_invalid'):
            rehearse_v4(self.directory, 'different-device')
        replay_journal = self.replay.path.with_name(self.replay.path.name + '-journal')
        replay_journal.touch()
        with self.assertRaisesRegex(RollbackDenied, 'copy_has_sqlite_sidecar'):
            rehearse_v4(self.directory, self.device)

    def test_v4_rollback_rehearsal_refuses_loss_of_terminal_history_and_prior_claims(self):
        store = self.store()
        self.assertTrue(self.replay.claim('request-prior'))
        store.set_request(expected_revision=0, value=8192, request_id='request-prior')
        with closing(sqlite3.connect(self.replay.path)) as db:
            db.execute('DELETE FROM claimed WHERE id=?', (hashlib.sha256(b'request-prior').digest(),))
            db.commit()
        with self.assertRaisesRegex(RollbackDenied, 'replay_missing_settings_claim'):
            rehearse_v4(self.directory, self.device)

        store.set_terminal(expected_revision=0, value=2, request_id='terminal-narrowed')
        with self.assertRaisesRegex(RollbackDenied, 'v4_would_discard_terminal_setting_or_history'):
            rehearse_v4(self.directory, self.device)
        store.set_terminal(expected_revision=1, value=8, request_id='terminal-restored')
        with self.assertRaisesRegex(RollbackDenied, 'v4_would_discard_terminal_setting_or_history'):
            rehearse_v4(self.directory, self.device)

    def test_simultaneous_terminal_updates_have_one_winner(self):
        first,second=self.store(),self.store()
        def update(item):
            store,value=item
            try:
                return store.set_terminal(expected_revision=0,value=value,request_id='terminal-limit-'+str(value))
            except SettingsConflict:
                return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes=list(executor.map(update,[(first,1),(second,2)]))
        self.assertEqual(sum(value=='conflict' for value in outcomes),1)
        self.assertIn(first.read_terminal()['max_terminal_sessions'],(1,2))

    def test_terminal_history_is_bounded_and_corruption_is_refused(self):
        store=self.store()
        for revision in range(130):
            store.set_terminal(expected_revision=revision,value=1+(revision%8),
                               request_id='terminal-history-'+str(revision))
        with closing(sqlite3.connect(store.path)) as db:
            revisions=db.execute('SELECT revision FROM terminal_changes ORDER BY revision').fetchall()
            self.assertEqual(len(revisions),128)
            self.assertEqual(revisions[0],(3,))
            db.execute('UPDATE terminal_changes SET new_value=9 WHERE revision=130')
            db.commit()
        with self.assertRaises(SettingsDenied):
            store.read_terminal()
        with self.assertRaises(SettingsDenied):
            self.store()

    def test_interrupted_v4_migration_rolls_back_before_retry(self):
        store=self.store()
        store.set_request(expected_revision=0,value=8192,request_id='request-prior')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('PRAGMA user_version=4')
            db.commit()
        code=('import os,sqlite3,sys; db=sqlite3.connect(sys.argv[1],isolation_level=None); '
              'db.execute("PRAGMA synchronous=FULL"); db.execute("BEGIN IMMEDIATE"); '
              'db.execute("CREATE TABLE terminal_settings (value INTEGER)"); '
              'db.execute("PRAGMA user_version=5"); os._exit(26)')
        child=subprocess.run([sys.executable,'-B','-c',code,str(store.path)],capture_output=True,timeout=15)
        self.assertEqual(child.returncode,26,child.stderr.decode(errors='replace'))
        migrated=self.store()
        self.assertEqual(migrated.read_request()['max_tool_request_bytes'],8192)
        self.assertEqual(migrated.read_terminal()['max_terminal_sessions'],8)

    def test_simultaneous_v4_migration_preserves_existing_limits(self):
        store=self.store()
        store.set_request(expected_revision=0,value=8192,request_id='request-prior')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('PRAGMA user_version=4')
            db.commit()
        with ThreadPoolExecutor(max_workers=2) as executor:
            migrated=list(executor.map(lambda _:self.store(),range(2)))
        for item in migrated:
            self.assertEqual(item.read_request()['max_tool_request_bytes'],8192)
            self.assertEqual(item.read_terminal()['max_terminal_sessions'],8)

    def test_v3_migration_preserves_result_limit_and_rejects_bad_state(self):
        store=self.store()
        store.set_result(expected_revision=0,value=16384,request_id='old-result')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('PRAGMA user_version=3')
            db.commit()
        migrated=self.store()
        self.assertEqual(migrated.read_result()['max_tool_result_bytes'],16384)
        self.assertEqual(migrated.read_request()['max_tool_request_bytes'],1048576)
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(5,))
            with self.assertRaises(ValueError):
                migrated._validate(db,version=3)
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('PRAGMA user_version=3')
            db.execute('UPDATE result_changes SET old_value=1')
            db.commit()
        with self.assertRaises(SettingsDenied):
            self.store()
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(3,))
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='request_settings'").fetchone())

    def test_simultaneous_request_updates_have_one_winner(self):
        first,second=self.store(),self.store()
        def update(item):
            store,value=item
            try:
                return store.set_request(expected_revision=0,value=value,request_id='request-limit-'+str(value))
            except SettingsConflict:
                return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes=list(executor.map(update,[(first,8192),(second,16384)]))
        self.assertEqual(sum(value=='conflict' for value in outcomes),1)
        self.assertIn(first.read_request()['max_tool_request_bytes'],(8192,16384))

    def test_simultaneous_v3_migration_preserves_existing_values(self):
        store=self.store()
        store.set_result(expected_revision=0,value=16384,request_id='result-prior')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('PRAGMA user_version=3')
            db.commit()
        with ThreadPoolExecutor(max_workers=2) as executor:
            migrated=list(executor.map(lambda _:self.store(),range(2)))
        for item in migrated:
            self.assertEqual(item.read_result()['max_tool_result_bytes'],16384)
            self.assertEqual(item.read_request()['max_tool_request_bytes'],1048576)

    def test_request_history_is_bounded(self):
        store=self.store()
        for revision in range(130):
            store.set_request(expected_revision=revision,value=8192+revision,
                              request_id='request-limit-'+str(revision))
        with closing(sqlite3.connect(store.path)) as db:
            revisions=db.execute('SELECT revision FROM request_changes ORDER BY revision').fetchall()
        self.assertEqual(len(revisions),128)
        self.assertEqual(revisions[0],(3,))
        self.assertEqual(store.read_request()['revision'],130)

    def test_interrupted_v3_migration_rolls_back_before_retry(self):
        store=self.store()
        store.set_result(expected_revision=0,value=16384,request_id='result-prior')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('PRAGMA user_version=3')
            db.commit()
        code=('import os,sqlite3,sys; db=sqlite3.connect(sys.argv[1],isolation_level=None); '
              'db.execute("PRAGMA synchronous=FULL"); db.execute("BEGIN IMMEDIATE"); '
              'db.execute("CREATE TABLE request_settings (value INTEGER)"); '
              'db.execute("PRAGMA user_version=4"); os._exit(25)')
        child=subprocess.run([sys.executable,'-B','-c',code,str(store.path)],capture_output=True,timeout=15)
        self.assertEqual(child.returncode,25,child.stderr.decode(errors='replace'))
        migrated=self.store()
        self.assertEqual(migrated.read_result()['max_tool_result_bytes'],16384)
        self.assertEqual(migrated.read_request()['max_tool_request_bytes'],1048576)

    def test_corrupt_request_history_is_refused(self):
        store=self.store()
        store.set_request(expected_revision=0,value=8192,request_id='request-limit-1')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('UPDATE request_changes SET old_value=1')
            db.commit()
        with self.assertRaises(SettingsDenied):
            store.read_request()
        with self.assertRaises(SettingsDenied):
            self.store()

    def test_v2_migration_keeps_existing_limits(self):
        store=self.store()
        store.set_max_calls(expected_revision=0,value=3,request_id='calls-prior')
        store.set_idle(expected_revision=0,value=10,request_id='idle-prior')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('DROP TABLE result_changes')
            db.execute('DROP TABLE result_settings')
            db.execute('PRAGMA user_version=2')
            db.commit()
        migrated=self.store()
        self.assertEqual(migrated.read()['max_calls_per_connection'],3)
        self.assertEqual(migrated.read_idle()['idle_receive_timeout_seconds'],10)
        self.assertEqual(migrated.read_result()['max_tool_result_bytes'],1048576)
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(5,))
            with self.assertRaises(ValueError):
                migrated._validate(db,version=2)

    def test_invalid_v2_is_not_migrated(self):
        store=self.store()
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('DROP TABLE result_changes')
            db.execute('DROP TABLE result_settings')
            db.execute('PRAGMA user_version=2')
            db.execute('UPDATE idle_settings SET idle_seconds=4')
            db.commit()
        with self.assertRaises(SettingsDenied):
            self.store()
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(2,))
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='result_settings'").fetchone())

    def test_interrupted_v2_migration_rolls_back_before_retry(self):
        store=self.store()
        store.set_idle(expected_revision=0,value=10,request_id='idle-prior')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('DROP TABLE result_changes')
            db.execute('DROP TABLE result_settings')
            db.execute('PRAGMA user_version=2')
            db.commit()
        code=('import os,sqlite3,sys; db=sqlite3.connect(sys.argv[1],isolation_level=None); '
              'db.execute("PRAGMA synchronous=FULL"); db.execute("BEGIN IMMEDIATE"); '
              'db.execute("CREATE TABLE result_settings (value INTEGER)"); '
              'db.execute("PRAGMA user_version=3"); os._exit(24)')
        child=subprocess.run([sys.executable,'-B','-c',code,str(store.path)],capture_output=True,timeout=15)
        self.assertEqual(child.returncode,24,child.stderr.decode(errors='replace'))
        migrated=self.store()
        self.assertEqual(migrated.read_idle()['idle_receive_timeout_seconds'],10)
        self.assertEqual(migrated.read_result()['max_tool_result_bytes'],1048576)

    def test_simultaneous_result_updates_have_one_winner(self):
        first,second=self.store(),self.store()
        def update(item):
            store,value=item
            try:
                return store.set_result(expected_revision=0,value=value,request_id='result-'+str(value))
            except SettingsConflict:
                return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes=list(executor.map(update,[(first,8192),(second,16384)]))
        self.assertEqual(sum(value=='conflict' for value in outcomes),1)
        self.assertIn(first.read_result()['max_tool_result_bytes'],(8192,16384))

    def test_corrupt_result_history_is_never_accepted(self):
        store=self.store()
        store.set_result(expected_revision=0,value=8192,request_id='result-1')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('UPDATE result_changes SET old_value=1')
            db.commit()
        with self.assertRaises(SettingsDenied):
            store.read_result()
        with self.assertRaises(SettingsDenied):
            self.store()

    def test_v1_store_migrates_atomically_without_resetting_existing_limit(self):
        store=self.store()
        store.set_max_calls(expected_revision=0,value=3,request_id='prior-change')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('DROP TABLE result_changes')
            db.execute('DROP TABLE result_settings')
            db.execute('DROP TABLE idle_changes')
            db.execute('DROP TABLE idle_settings')
            db.execute('PRAGMA user_version=1')
            db.commit()
        migrated=self.store()
        self.assertEqual(migrated.read()['max_calls_per_connection'],3)
        self.assertEqual(migrated.read()['revision'],1)
        self.assertEqual(migrated.read_idle()['idle_receive_timeout_seconds'],50)
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(5,))
            with self.assertRaises(ValueError):
                migrated._validate(db,version=1)

    def test_invalid_idle_history_fails_closed(self):
        store=self.store()
        store.set_idle(expected_revision=0,value=10,request_id='idle-1')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('UPDATE idle_changes SET old_value=4')
            db.commit()
        with self.assertRaises(SettingsDenied):
            store.read()
        with self.assertRaises(SettingsDenied):
            self.store()

    def test_corrupt_v1_is_not_migrated_or_reset(self):
        store=self.store()
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('DROP TABLE result_changes')
            db.execute('DROP TABLE result_settings')
            db.execute('DROP TABLE idle_changes')
            db.execute('DROP TABLE idle_settings')
            db.execute('PRAGMA user_version=1')
            db.execute('UPDATE settings SET max_calls=3 WHERE id=1')
            db.commit()
        with self.assertRaises(SettingsDenied):
            self.store()
        with closing(sqlite3.connect(store.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(1,))
            self.assertEqual(db.execute('SELECT revision,max_calls FROM settings').fetchone(),(0,3))
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='idle_settings'").fetchone())

    def test_interrupted_schema_migration_recovers_prior_state(self):
        store=self.store()
        store.set_max_calls(expected_revision=0,value=3,request_id='prior-change')
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('DROP TABLE terminal_changes')
            db.execute('DROP TABLE terminal_settings')
            db.execute('DROP TABLE request_changes')
            db.execute('DROP TABLE request_settings')
            db.execute('DROP TABLE result_changes')
            db.execute('DROP TABLE result_settings')
            db.execute('DROP TABLE idle_changes')
            db.execute('DROP TABLE idle_settings')
            db.execute('PRAGMA user_version=1')
            db.commit()
        code=('import os,sqlite3,sys; db=sqlite3.connect(sys.argv[1],isolation_level=None); '
              'db.execute("PRAGMA synchronous=FULL"); db.execute("BEGIN IMMEDIATE"); '
              'db.execute("CREATE TABLE idle_settings (value INTEGER)"); '
              'db.execute("PRAGMA user_version=2"); os._exit(23)')
        child=subprocess.run([sys.executable,'-B','-c',code,str(store.path)],capture_output=True,timeout=15)
        self.assertEqual(child.returncode,23,child.stderr.decode(errors='replace'))
        migrated=self.store()
        self.assertEqual(migrated.read()['max_calls_per_connection'],3)
        self.assertEqual(migrated.read()['revision'],1)
        self.assertEqual(migrated.read_idle()['idle_receive_timeout_seconds'],50)

    def test_simultaneous_first_provision_has_one_creator_and_no_reset(self):
        barrier=Barrier(2)
        def claim(marker):
            barrier.wait(timeout=5)
            return self.replay.claim(marker)
        def provision(_):
            try:
                return PersonalSessionSettings(self.directory,self.device,
                    marker_exists=self.replay.contains,marker_claim=claim)
            except SettingsDenied:
                return None
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes=list(executor.map(provision,range(2)))
        self.assertEqual(sum(value is not None for value in outcomes),1)
        self.assertEqual(self.store().read()['revision'],0)
        self.assertEqual(self.store().read()['max_calls_per_connection'],64)


if __name__ == '__main__':
    unittest.main()
