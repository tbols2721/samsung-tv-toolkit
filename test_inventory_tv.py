"""Offline checks for the read-only application inventory."""
from contextlib import redirect_stdout
import io
import json
import unittest
from unittest.mock import patch

import check_tv
import inventory_tv
from test_check_tv import FragmentedSocket


LISTING = '''apps count: 1
-------------------------------------
-----app_title = YouTube-----
-----app_tizen_id = example.youtube-----
-----is_removable = 0-----
-----device_serial = private-----
-------------------------------------
'''


class InventoryTests(unittest.TestCase):
    def test_multiple_queries_reuse_connection_with_distinct_stream_ids(self):
        sock = FragmentedSocket(
            check_tv.packet(b'CNXN', 0x00100000, 4096) +
            check_tv.packet(b'OKAY', 19, 1) +
            check_tv.packet(b'WRTE', 19, 1, LISTING.encode()) +
            check_tv.packet(b'CLSE', 0, 1) +
            check_tv.packet(b'OKAY', 20, 2) +
            check_tv.packet(b'WRTE', 20, 2, b'apps count: 0') +
            check_tv.packet(b'CLSE', 0, 2))
        with patch('inventory_tv.socket.create_connection', return_value=sock) as connect:
            with inventory_tv.AppSession('10.20.30.40', 1) as session:
                self.assertEqual(session.read_service('shell:0 vd_applist'), LISTING)
                self.assertEqual(session.read_service('shell:0 vd_applist'), 'apps count: 0')
        connect.assert_called_once()
        self.assertIn(check_tv.packet(b'OPEN', 2, 0, b'shell:0 vd_applist\0'), sock.sent)

    def test_fragmented_exchange_sends_only_fixed_inventory_query(self):
        payload = LISTING.encode()
        sock = FragmentedSocket(
            check_tv.packet(b'CNXN', 0x00100000, 4096) +
            check_tv.packet(b'OKAY', 19, 1) +
            check_tv.packet(b'WRTE', 19, 1, payload[:7]) +
            check_tv.packet(b'WRTE', 19, 1, payload[7:]) +
            check_tv.packet(b'CLSE', 19, 1))
        with patch('inventory_tv.socket.create_connection', return_value=sock):
            text = inventory_tv.read_app_listing('10.20.30.40', 1)
        self.assertEqual(text, LISTING)
        self.assertEqual(sock.sent[1], check_tv.packet(b'OPEN', 1, 0, b'shell:0 vd_applist\0'))
        self.assertEqual(sock.sent[-1], check_tv.packet(b'CLSE', 1, 19))

    def test_parse_keeps_only_application_fields(self):
        self.assertEqual(inventory_tv.parse_apps(LISTING), [{
            'app_title': 'YouTube', 'app_tizen_id': 'example.youtube', 'is_removable': '0'}])

    def test_conflicting_fields_do_not_become_a_valid_report(self):
        template = """apps count: 1
-------------------
-----app_title = Synthetic-----
-----app_tizen_id = example.first-----
-----is_removable = 0-----
{conflict}
-------------------
"""
        for conflict in (
            '-----app_tizen_id = example.second-----',
            '-----is_removable = 1-----',
            '-----app_title = Another synthetic title-----',
        ):
            with self.subTest(conflict=conflict):
                with self.assertRaisesRegex(ValueError, 'Conflicting application field'):
                    inventory_tv.parse_apps(template.format(conflict=conflict))

        # Run the actual report entry point with all I/O replaced by fixture data.
        output = io.StringIO()
        with patch('inventory_tv.read_app_listing', return_value=template.format(
                conflict='-----app_tizen_id = example.second-----')), \
             patch('sys.argv', ['inventory_tv.py', '10.20.30.40']), \
             redirect_stdout(output):
            self.assertEqual(inventory_tv.main(), 1)
        report = json.loads(output.getvalue())
        self.assertIn('inventory_error', report)
        self.assertNotIn('apps', report)
        self.assertNotIn('example.first', output.getvalue())
        self.assertNotIn('example.second', output.getvalue())

    def test_identical_repeated_fields_remain_accepted(self):
        repeated = LISTING.replace(
            '-----is_removable = 0-----',
            '-----is_removable = 0-----\n-----is_removable = 0-----')
        self.assertEqual(inventory_tv.parse_apps(repeated),
                         inventory_tv.parse_apps(LISTING))

    def test_explicit_zero_is_valid(self):
        self.assertEqual(inventory_tv.parse_apps('apps count: 0'), [])

    def test_refusal_and_incomplete_lists_are_not_empty_successes(self):
        for text in ('', 'permission denied', LISTING.replace('count: 1', 'count: 2')):
            with self.subTest(text=text[:20]):
                with self.assertRaises(ValueError):
                    inventory_tv.parse_apps(text)

    def test_wrong_stream_rejected(self):
        sock = FragmentedSocket(
            check_tv.packet(b'CNXN', 0x00100000, 4096) +
            check_tv.packet(b'OKAY', 19, 1) +
            check_tv.packet(b'WRTE', 20, 1, b'private'))
        with patch('inventory_tv.socket.create_connection', return_value=sock):
            with self.assertRaisesRegex(ValueError, 'another stream'):
                inventory_tv.read_app_listing('10.20.30.40', 1)

    def test_zero_remote_id_close_is_allowed_only_for_this_local_stream(self):
        for recipient in (1, 2):
            sock = FragmentedSocket(
                check_tv.packet(b'CNXN', 0x00100000, 4096) +
                check_tv.packet(b'OKAY', 19, 1) +
                check_tv.packet(b'WRTE', 19, 1, LISTING.encode()) +
                check_tv.packet(b'CLSE', 0, recipient))
            with self.subTest(recipient=recipient), \
                    patch('inventory_tv.socket.create_connection', return_value=sock):
                if recipient == 1:
                    self.assertEqual(inventory_tv.read_app_listing('10.20.30.40', 1), LISTING)
                else:
                    with self.assertRaisesRegex(ValueError, 'another stream'):
                        inventory_tv.read_app_listing('10.20.30.40', 1)


if __name__ == '__main__':
    unittest.main()
