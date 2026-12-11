#!/usr/bin/env python3
"""Idempotence and failure atomicity against the generated source tree."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'main/patch_minitor.py'
NAMES = ['consensus.c', 'minitor.c', 'onion_service.c', 'port.c', 'core.c']


class PatchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.stage = Path(self.temporary.name)
        for name in NAMES:
            source = ROOT / 'components/minitor/src' / name
            target = self.stage / 'components/minitor/src' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        (self.stage / 'main').mkdir()
        shutil.copyfile(ROOT / 'main/main.c', self.stage / 'main/main.c')

    def tearDown(self):
        self.temporary.cleanup()

    def contents(self):
        return {str(p.relative_to(self.stage)): p.read_bytes() for p in self.stage.rglob('*.c')}

    def test_idempotent(self):
        before = self.contents()
        subprocess.run(['python3', str(SCRIPT)], cwd=self.stage, check=True, capture_output=True)
        subprocess.run(['python3', str(SCRIPT)], cwd=self.stage, check=True, capture_output=True)
        self.assertEqual(before, self.contents())

    def test_upgrade_v1_then_idempotent(self):
        before = self.contents()
        subprocess.run(['git', 'apply', '--reverse', str(ROOT / 'main/minitor_patches/v1-to-v2.patch')],
                       cwd=self.stage / 'components/minitor', check=True)
        self.assertNotEqual(before, self.contents())
        subprocess.run(['python3', str(SCRIPT)], cwd=self.stage, check=True, capture_output=True)
        self.assertEqual(before, self.contents())
        subprocess.run(['python3', str(SCRIPT)], cwd=self.stage, check=True, capture_output=True)
        self.assertEqual(before, self.contents())

    def test_drift_no_partial_write(self):
        p = self.stage / 'components/minitor/src/consensus.c'
        p.write_text(p.read_text().replace('static int d_start_descriptor_fetch(', 'static int changed_upstream('))
        before = self.contents()
        result = subprocess.run(['python3', str(SCRIPT)], cwd=self.stage, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(before, self.contents())

    def test_application_drift_no_partial_write(self):
        p = self.stage / 'main/main.c'
        p.write_text(p.read_text().replace('init_batch_v1', 'changed_schema'))
        before = self.contents()
        result = subprocess.run(['python3', str(SCRIPT)], cwd=self.stage, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(before, self.contents())


if __name__ == '__main__':
    unittest.main(verbosity=2)
