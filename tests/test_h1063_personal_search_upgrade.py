"""Pin consistency and fail-closed handling for the offline search upgrade."""
import unittest
from pathlib import Path
import tempfile
from unittest.mock import patch

from device_fabric import windows_personal_yfc_runner as runner
from scripts import h1063_personal_search_upgrade as upgrade


class PersonalSearchUpgradeTests(unittest.TestCase):
    def test_candidate_pins_are_the_bytes_accepted_by_the_runner(self):
        self.assertEqual(upgrade.PATCHED_MANAGER_SHA256, runner.SEARCH_MANAGER_SHA256)
        self.assertEqual(upgrade.PATCHED_HANDLERS_SHA256, runner.SEARCH_HANDLERS_SHA256)

    def test_changed_or_missing_inputs_are_denied(self):
        for manager, handlers in ((b'', b''), (b'changed', b'changed'), (None, b''), (b'', None)):
            with self.subTest(manager=type(manager).__name__, handlers=type(handlers).__name__):
                with self.assertRaisesRegex(ValueError, 'personal_search_upgrade_denied'):
                    upgrade.patch(manager, handlers)

    def test_missing_or_ambiguous_patch_anchor_is_denied(self):
        for source in (b'missing', b'anchor anchor'):
            with self.subTest(source=source), self.assertRaises(ValueError):
                upgrade._replace(source, b'anchor', b'replacement')

    def test_staging_writes_a_new_pair_without_overwriting_inputs(self):
        with tempfile.TemporaryDirectory(prefix='h1063-search-stage-') as name:
            root = Path(name).resolve()
            manager, handlers, output = root / 'manager.js', root / 'handlers.js', root / 'output'
            manager.write_bytes(b'old manager')
            handlers.write_bytes(b'old handlers')
            with patch.object(upgrade, 'patch', return_value=(b'new manager', b'new handlers')):
                upgrade.stage(manager, handlers, output)
                self.assertEqual((output / 'search-manager.js').read_bytes(), b'new manager')
                self.assertEqual((output / 'search-handlers.js').read_bytes(), b'new handlers')
                with self.assertRaises(FileExistsError):
                    upgrade.stage(manager, handlers, output)
            self.assertEqual(manager.read_bytes(), b'old manager')
            self.assertEqual(handlers.read_bytes(), b'old handlers')


if __name__ == '__main__':
    unittest.main()
