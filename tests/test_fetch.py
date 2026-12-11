#!/usr/bin/env python3
"""Host regression tests: python3 tests/test_fetch.py [--sanitize].

Requires patched components/minitor, gcc, libssl-dev; no network/ESP32 required.
The C under test is extracted from the generated consensus.c, not reimplemented.
"""
import base64
import hashlib
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SANITIZE = '--sanitize' in sys.argv
if SANITIZE:
    sys.argv.remove('--sanitize')


def descriptor(index, extra=b''):
    der = bytes((index + i) % 256 for i in range(140))
    master = bytes([index]) * 32
    ntor = bytes([index + 1]) * 32
    encoded = base64.b64encode(der)
    rsa = b'\n'.join(encoded[i:i+64] for i in range(0, len(encoded), 64))
    data = (b'router Test 127.0.0.1 9001 0 9030\n'
            b'master-key-ed25519 ' + base64.b64encode(master).rstrip(b'=') + b'\n'
            b'signing-key\n-----BEGIN RSA PUBLIC KEY-----\n' + rsa +
            b'\n-----END RSA PUBLIC KEY-----\nntor-onion-key ' + base64.b64encode(ntor) + b'\n' +
            extra + b'router-signature\n')
    record = hashlib.sha1(der).digest() + hashlib.sha1(data).digest() + master + ntor
    return record, data + b'-----BEGIN SIGNATURE-----\nAAAA\n-----END SIGNATURE-----\n'


class FetchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.temporary.name)
        cls.binary = cls.tmp / 'fetch-test'
        source = (ROOT / 'components/minitor/src/consensus.c').read_text()
        functions = source[source.index('static int d_start_descriptor_fetch('):
                           source.index('/* Bounded retry;')]
        encoding = (ROOT / 'components/minitor/src/encoding.c').read_text()
        decoder = encoding[encoding.index('static const char* base64_table'):
                           encoding.index('void v_base_64_encode(')]
        decoder = decoder.replace('static const char* base32_table = "abcdefghijklmnopqrstuvwxyz234567";', '')
        harness = (ROOT / 'tests/fetch_harness.c').read_text().replace(
            '/* EXTRACTED_FUNCTIONS */', decoder + '\n' + functions)
        c_file = cls.tmp / 'test.c'
        c_file.write_text(harness)
        command = ['gcc', '-std=c99', '-Wall', '-Wextra', '-Werror', '-Wno-deprecated-declarations',
                   '-g', str(c_file), '-lcrypto', '-o', str(cls.binary)]
        if SANITIZE:
            command += ['-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-no-pie']
        subprocess.run(command, check=True)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def response(self, records, payload, expected=0, chunks=(1, 7, 511, 512)):
        path = self.tmp / 'fixture.bin'
        path.write_bytes(bytes([len(records)]) + b''.join(records) + payload)
        for chunk in chunks:
            with self.subTest(chunk=chunk):
                subprocess.run([str(self.binary), str(path), str(chunk), str(expected)], check=True)

    def test_request_sizes_partial_send_eintr(self):
        for n in range(1, 33):
            actual = subprocess.check_output([str(self.binary), 'request', str(n)])
            hashes = '+'.join(bytes((i+j) % 256 for j in range(20)).hex().upper() for i in range(n))
            expected = f'GET /tor/server/d/{hashes} HTTP/1.0\r\nHost: 127.0.0.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n'.encode()
            self.assertEqual(actual, expected)

    def test_invalid_sizes_and_zero_send(self):
        for n in (0, 33):
            subprocess.run([str(self.binary), 'request', str(n)], check=True)
        subprocess.run([str(self.binary), 'request', '16', 'zero-send'], check=True)

    def test_complete_batch_out_of_order(self):
        items = [descriptor(i) for i in range(32)]
        self.response([r for r, _ in items], b'HTTP/1.0 200 OK\r\n\r\n' + b''.join(d for _, d in reversed(items)))

    def test_partial_final_batch(self):
        items = [descriptor(i) for i in range(3)]
        self.response([r for r, _ in items], b'HTTP/1.1 200 OK\r\nServer: test\r\n\r\n' + b''.join(d for _, d in items))

    def test_real_directory_descriptors_identity_encoding(self):
        records, bodies = [], []
        for path in sorted((ROOT / 'tests/fixtures').glob('*.txt')):
            data = path.read_bytes()
            start = data.index(b'router ')
            end = data.index(b'router-signature\n', start) + len(b'router-signature\n')
            signing = re.search(rb'\nsigning-key\n-----BEGIN RSA PUBLIC KEY-----\n(.*?)\n-----END RSA PUBLIC KEY-----', data, re.S).group(1)
            der = base64.b64decode(signing)
            master = re.search(rb'\nmaster-key-ed25519 (\S+)', data).group(1)
            ntor = re.search(rb'\nntor-onion-key (\S+)', data).group(1)
            records.append(hashlib.sha1(der).digest() + hashlib.sha1(data[start:end]).digest() +
                           base64.b64decode(master + b'=' * (-len(master) % 4)) +
                           base64.b64decode(ntor + b'=' * (-len(ntor) % 4)))
            bodies.append(data[start:])
        self.assertEqual(len(records), 3)
        payload = b''.join(bodies)
        headers = b'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: identity\r\nContent-Length: ' + str(len(payload)).encode() + b'\r\n\r\n'
        self.response(records, headers + payload)

    def test_identity_encoding_case_and_whitespace(self):
        r, d = descriptor(1)
        for header in (b'Content-Encoding:identity', b'content-encoding:  IDENTITY  ',
                       b'Content-Encoding:\tidentity\t'):
            self.response([r], b'HTTP/1.0 200 OK\r\n' + header + b'\r\n\r\n' + d)
        for value in (b'identity,gzip', b'identityX', b'', b'deflate'):
            self.response([r], b'HTTP/1.0 200 OK\r\nContent-Encoding: ' + value + b'\r\n\r\n' + d, -1)

    def test_failure_reason_is_logged(self):
        r, d = descriptor(1)
        path = self.tmp / 'fixture.bin'
        path.write_bytes(b'\x01' + r + b'HTTP/1.0 503 Unavailable\r\n\r\n')
        result = subprocess.run([str(self.binary), str(path), '7', '-1'], check=True,
                                env=dict(os.environ, FETCH_TEST_LOG='1'), capture_output=True, text=True)
        self.assertIn('fail=http-status status=503 parsed=0/1', result.stderr)

    def test_truncated_body(self):
        r, d = descriptor(1)
        self.response([r], b'HTTP/1.0 200 OK\r\n\r\n' + d[:100], -1)

    def test_missing_descriptor(self):
        r, d = descriptor(1)
        r2, _ = descriptor(2)
        self.response([r, r2], b'HTTP/1.0 200 OK\r\n\r\n' + d, -1)

    def test_duplicate_descriptor(self):
        r, d = descriptor(1)
        r2, _ = descriptor(2)
        self.response([r, r2], b'HTTP/1.0 200 OK\r\n\r\n' + d + d, -1)

    def test_unrequested_identity(self):
        r, _ = descriptor(1)
        _, d = descriptor(2)
        self.response([r], b'HTTP/1.0 200 OK\r\n\r\n' + d, -1)

    def test_corrupt_digest(self):
        r, d = descriptor(1)
        self.response([r], b'HTTP/1.0 200 OK\r\n\r\n' + d.replace(b'router Test', b'router Evil'), -1)

    def test_invalid_base64(self):
        r, d = descriptor(1)
        self.response([r], b'HTTP/1.0 200 OK\r\n\r\n' + d.replace(b'ntor-onion-key A', b'ntor-onion-key !'), -1)

    def test_unpadded_44_byte_base64_does_not_overflow(self):
        r, d = descriptor(1)
        key = base64.b64encode(bytes([2]) * 32)
        self.response([r], b'HTTP/1.0 200 OK\r\n\r\n' + d.replace(key, key[:-1] + b'A'), -1)

    def test_key_extra_arguments(self):
        r, d = descriptor(1)
        key = base64.b64encode(bytes([2]) * 32)
        d = d.replace(key + b'\n', key + b' future-extension\n')
        signed = d[:d.index(b'router-signature\n') + len(b'router-signature\n')]
        r = r[:20] + hashlib.sha1(signed).digest() + r[40:]
        self.response([r], b'HTTP/1.0 200 OK\r\n\r\n' + d)

    def test_missing_key_does_not_mix_descriptors(self):
        r, d = descriptor(1)
        r2, d2 = descriptor(2)
        d = b'\n'.join(line for line in d.split(b'\n') if not line.startswith(b'master-key-ed25519'))
        self.response([r, r2], b'HTTP/1.0 200 OK\r\n\r\n' + d + d2, -1)

    def test_long_optional_line_is_hashed(self):
        r, d = descriptor(1, b'contact ' + b'x' * 2000 + b'\n')
        self.response([r], b'HTTP/1.0 200 OK\r\n\r\n' + d)

    def test_http_errors_and_unsupported_encoding(self):
        r, d = descriptor(1)
        for headers in (b'HTTP/1.0 404 Not Found\r\n\r\n', b'HTTP/1.0 2000 Wrong\r\n\r\n',
                        b'HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n',
                        b'HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n',
                        b'HTTP/1.0 200 OK\r\nX: ' + b'x'*300 + b'\r\n\r\n'):
            self.response([r], headers+d, -1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
