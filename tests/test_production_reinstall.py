"""Regression tests for inactive DNS reuse and journal rotation."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.production_services import validate_inactive_unit, bind_recovery_plan
from core.production_lock import production_transaction


def state(load, unit, active='inactive', pid='0'):
    return dict(LoadState=load, UnitFileState=unit, ActiveState=active, MainPID=pid)


class InactiveReuseTests(unittest.TestCase):
    def test_existing_disabled(self):
        original = state('loaded', 'disabled')
        validate_inactive_unit(original)
        self.assertEqual(bind_recovery_plan(original, state('loaded', 'enabled', 'active', '123')),
                         ['stop', 'disable', 'mask'])

    def test_existing_mask(self):
        original = state('masked', 'masked')
        self.assertEqual(bind_recovery_plan(original, original), [])

    def test_active_or_enabled_rejected(self):
        for original in (state('loaded', 'enabled'), state('loaded', 'disabled', 'active', '123')):
            with self.assertRaises(RuntimeError):
                validate_inactive_unit(original)

    @unittest.skipUnless(os.geteuid() == 0, 'Root journal ownership required')
    def test_recovered_journal_rotated(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with patch('core.production_lock.PRODUCTION_STATE', str(base)), patch('core.production_lock.production_lock', return_value=__import__('contextlib').nullcontext()):
                with production_transaction(create=True) as journal:
                    record = journal / 'recovery-state.json'
                    record.write_text('{"status":"COMPLETED"}')
                    record.chmod(0o600)
                with production_transaction(create=True) as journal:
                    self.assertFalse((journal / 'recovery-state.json').exists())
                self.assertEqual(len(list(base.glob('recovered-*'))), 1)
                with self.assertRaises(RuntimeError):
                    with production_transaction(create=True):
                        pass
