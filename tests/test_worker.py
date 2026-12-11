#!/usr/bin/env python3
"""Two concurrent C workers + bounded 9-slot queues; no Tor network needed."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SANITIZE = '--sanitize' in sys.argv
if SANITIZE:
    sys.argv.remove('--sanitize')


class WorkerTests(unittest.TestCase):
    def test_concurrent_workers(self):
        code = (ROOT / 'components/minitor/src/consensus.c').read_text()
        worker = code[code.index('/* Bounded retry;'):code.index('static int d_parse_date_string(')]
        harness = (ROOT / 'tests/worker_harness.c').read_text().replace('/* EXTRACTED_WORKER */', worker)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'worker.c'
            binary = Path(directory) / 'worker'
            source.write_text(harness)
            command = ['gcc', '-std=c99', '-Wall', '-Wextra', '-Werror', '-g', '-pthread', str(source), '-o', str(binary)]
            if SANITIZE:
                command += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-no-pie']
            subprocess.run(command, check=True)
            for total in (0, 1, 3, 15, 16, 17, 31, 32, 33, 50, 5000):
                with self.subTest(total=total):
                    subprocess.run([str(binary), str(total), '0'], check=True, timeout=10)
            for mode in (1, 2, 3, 4, 5):
                with self.subTest(failure=mode):
                    subprocess.run([str(binary), '5000', str(mode)], check=True, timeout=10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
