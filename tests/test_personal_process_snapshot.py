"""Process selections are bound to expiring OS handles, never reopened PIDs."""
import os
import unittest
from unittest.mock import patch

from device_fabric import personal_process_snapshot as snapshot


def listing(*pids):
    text = '\n'.join(f'PID: {pid}, Command: old-name, CPU: 1.0, Memory: 2.0%' for pid in pids)
    return {'content':[{'type':'text','text':text}], 'isError':False}


class ProcessSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = snapshot.ProcessSnapshot()
        self.addCleanup(self.snapshot.close)
        self.pin_name = '_windows_pin' if os.name == 'nt' else '_linux_pin'

    def test_reused_pid_never_reopens_a_new_process(self):
        old, new = object(), object()
        with patch.object(snapshot, self.pin_name, side_effect=[(old,'same.exe'),(new,'same.exe')]) as pin, \
             patch.object(snapshot, '_terminate', return_value=False) as terminate, \
             patch.object(snapshot, '_close') as close:
            result = self.snapshot.capture(listing(200001))
            self.assertIn('Command: same.exe', result['content'][0]['text'])
            self.assertIn('terminate: snapshot', result['content'][0]['text'])
            token = self.snapshot._snapshot_id
            # The retained object has exited; a same-PID replacement must not
            # be opened or terminated during the later kill request.
            self.assertEqual(self.snapshot.terminate(200001,token),'unknown')
            pin.assert_called_once_with(200001)
            terminate.assert_called_once_with(old)
            close.assert_called_once_with(old)
            self.assertEqual(self.snapshot.terminate(200001,token),'refused')

    def test_expired_or_replaced_snapshot_closes_handles(self):
        first, second = object(), object()
        with patch.object(snapshot, self.pin_name, side_effect=[(first,'a'),(second,'b')]), \
             patch.object(snapshot, '_close') as close, \
             patch.object(snapshot.time, 'monotonic', return_value=100.0):
            self.snapshot.capture(listing(200001))
            old_generation = self.snapshot._generation
            old_token = self.snapshot._snapshot_id
            self.snapshot.capture(listing(200002))
            new_token = self.snapshot._snapshot_id
            self.assertNotEqual(old_token,new_token)
            close.assert_called_once_with(first)
            self.snapshot._expire(old_generation)
            self.assertIn(200002, self.snapshot._pins)
            self.assertEqual(self.snapshot.terminate(200002,old_token),'refused')
            self.assertIn(200002, self.snapshot._pins)
        with patch.object(snapshot, '_close') as close, \
             patch.object(snapshot.time, 'monotonic', return_value=131.0):
            self.assertEqual(self.snapshot.terminate(200002,new_token),'refused')
            close.assert_called_once_with(second)

    def test_snapshot_handle_count_is_bounded(self):
        pids = list(range(200000,200260))
        with patch.object(snapshot, self.pin_name, side_effect=lambda pid:(pid,'fixture')) as pin, \
             patch.object(snapshot, '_close') as close:
            result = self.snapshot.capture(listing(*pids))
            self.assertEqual(pin.call_count,snapshot.MAX_PINS)
            self.assertEqual(len(self.snapshot._pins),snapshot.MAX_PINS)
            self.assertIn('terminate: unavailable',result['content'][0]['text'])
            self.snapshot.close()
            self.assertEqual(close.call_count,snapshot.MAX_PINS)

    def test_capture_budget_stops_acquiring_new_handles(self):
        with patch.object(snapshot,self.pin_name,return_value=(object(),'fixture')) as pin, \
             patch.object(snapshot,'_close'), \
             patch.object(snapshot.time,'monotonic',side_effect=[100.0,100.1,102.1,102.1]):
            out=self.snapshot.capture(listing(200001,200002))
            pin.assert_called_once_with(200001)
            self.assertIn('terminate: unavailable',out['content'][0]['text'])
            self.snapshot.close()

    def test_old_client_token_cannot_target_same_pid_in_new_snapshot(self):
        old, new = object(), object()
        with patch.object(snapshot,self.pin_name,side_effect=[(old,'worker'),(new,'worker')]), \
             patch.object(snapshot,'_close') as close, \
             patch.object(snapshot,'_terminate',return_value=True) as terminate:
            self.snapshot.capture(listing(200001))
            old_id=self.snapshot._snapshot_id
            self.snapshot.capture(listing(200001))
            new_id=self.snapshot._snapshot_id
            self.assertNotEqual(old_id,new_id)
            self.assertEqual(self.snapshot.terminate(200001,old_id),'refused')
            terminate.assert_not_called()
            self.assertEqual(self.snapshot.terminate(200001,new_id),'terminated')
            terminate.assert_called_once_with(new)
            self.assertEqual(close.call_count,2)

    def test_malformed_list_fails_closed(self):
        self.assertTrue(self.snapshot.capture(None)['isError'])
        self.assertTrue(self.snapshot.capture({'content':[]})['isError'])
        self.assertEqual(self.snapshot.terminate(200001,'a'*32),'refused')

    def test_managed_or_ambiguous_sessions_are_not_advertised_as_terminable(self):
        with patch.object(snapshot, self.pin_name, return_value=(object(),'fixture')) as pin:
            out=self.snapshot.capture(listing(200001),excluded={200001})
            self.assertIn('terminate: unavailable',out['content'][0]['text'])
            out=self.snapshot.capture(listing(200002),enabled=False)
            self.assertIn('terminate: unavailable',out['content'][0]['text'])
            pin.assert_not_called()


if __name__ == '__main__':
    unittest.main()
