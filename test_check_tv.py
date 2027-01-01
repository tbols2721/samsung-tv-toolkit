"""Offline protocol checks. These do not establish compatibility with a TV."""
import io
import struct
import time
import unittest
from unittest.mock import patch

import check_tv


class FragmentedSocket:
    def __init__(self, wire):
        self.wire = wire
        self.sent = []

    def recv(self, size):
        # Force headers, length prefixes and text across arbitrary TCP boundaries.
        result, self.wire = self.wire[:min(size, 3)], self.wire[min(size, 3):]
        return result

    def settimeout(self, timeout):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class ProtocolTests(unittest.TestCase):
    def test_fragmented_capability_exchange_and_identity_filter(self):
        text = b'platform_version:10.0\ncpu_arch:aarch64\ndevice_name:private\n'
        payload = struct.pack('<H', len(text)) + text
        sock = FragmentedSocket(
            check_tv.packet(b'CNXN', 0x00100000, 4096, b'device::\0') +
            check_tv.packet(b'OKAY', 19, 1) +
            check_tv.packet(b'WRTE', 19, 1, payload[:1]) +
            check_tv.packet(b'WRTE', 19, 1, payload[1:]))
        with patch('check_tv.socket.create_connection', return_value=sock):
            result = check_tv.read_capabilities('10.20.30.40', 1)
        self.assertEqual(result, {'platform_version': '10.0', 'cpu_arch': 'aarch64'})
        self.assertEqual(sock.sent[1], check_tv.packet(b'OPEN', 1, 0, b'capability:\0'))
        self.assertEqual(sock.sent[-1], check_tv.packet(b'CLSE', 1, 19))

    def test_authentication_is_not_bypassed(self):
        sock = FragmentedSocket(check_tv.packet(b'AUTH', 1, 0, b'challenge'))
        with patch('check_tv.socket.create_connection', return_value=sock):
            with self.assertRaises(PermissionError):
                check_tv.read_capabilities('10.20.30.40', 1)
        self.assertEqual(len(sock.sent), 1)

    def test_reject_corrupt_checksum(self):
        wire = bytearray(check_tv.packet(b'WRTE', 19, 1, b'abc'))
        wire[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'checksum'):
            check_tv.receive(FragmentedSocket(bytes(wire)), time.monotonic() + 1)

    def test_reject_oversized_frame_before_payload_read(self):
        code = int.from_bytes(b'WRTE', 'little')
        wire = check_tv.HEADER.pack(code, 19, 1, check_tv.MAX_FRAME + 1, 0, code ^ 0xffffffff)
        with self.assertRaisesRegex(ValueError, 'oversized'):
            check_tv.receive(FragmentedSocket(wire), time.monotonic() + 1)

    def test_reject_truncated_capability_payload(self):
        with self.assertRaisesRegex(ValueError, 'length'):
            check_tv.parse_capabilities(b'\x20\x00too short')

    def test_reject_wrong_stream(self):
        sock = FragmentedSocket(
            check_tv.packet(b'CNXN', 0x00100000, 4096, b'device::\0') +
            check_tv.packet(b'OKAY', 19, 1) +
            check_tv.packet(b'WRTE', 20, 1, b'abc'))
        with patch('check_tv.socket.create_connection', return_value=sock):
            with self.assertRaisesRegex(ValueError, 'another stream'):
                check_tv.read_capabilities('10.20.30.40', 1)


class InspectionTests(unittest.TestCase):
    def test_http_refusal_does_not_hide_working_sdb(self):
        capabilities = {'platform_version': '10.0', 'cpu_arch': 'armv7'}
        with patch('check_tv.socket.socket') as route, \
                patch('check_tv.urllib.request.build_opener') as opener, \
                patch('check_tv.read_capabilities', return_value=capabilities) as sdb:
            route.return_value.__enter__.return_value.getsockname.return_value = ('10.20.30.41', 0)
            opener.return_value.open.side_effect = ConnectionRefusedError(111, 'Connection refused')
            report, status = check_tv.inspect('10.20.30.40', 5)
        self.assertEqual(status, 0)
        self.assertIn('identity_error', report)
        self.assertEqual(report['sdb_capabilities'], capabilities)
        sdb.assert_called_once_with('10.20.30.40', 5)

    def test_both_services_unavailable_preserves_errors(self):
        with patch('check_tv.socket.socket'), \
                patch('check_tv.urllib.request.build_opener') as opener, \
                patch('check_tv.read_capabilities', side_effect=ConnectionRefusedError(111, 'Connection refused')):
            opener.return_value.open.side_effect = ConnectionRefusedError(111, 'Connection refused')
            report, status = check_tv.inspect('10.20.30.40', 5)
        self.assertEqual(status, 1)
        self.assertIn('identity_error', report)
        self.assertIn('sdb_error', report)
        self.assertNotIn('access_verified', report)

    def test_known_developer_mode_off_does_not_attempt_sdb(self):
        with patch('check_tv.socket.socket'), \
                patch('check_tv.urllib.request.build_opener') as opener, \
                patch('check_tv.read_capabilities') as sdb:
            opener.return_value.open.return_value = io.BytesIO(b'{"device":{"developerMode":"0"}}')
            report, status = check_tv.inspect('10.20.30.40', 5)
        self.assertEqual(status, 2)
        self.assertIn('next_step', report)
        sdb.assert_not_called()


if __name__ == '__main__':
    unittest.main()
