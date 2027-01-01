"""Checks that removal cannot target the retained apps or unknown components."""
import unittest
from unittest.mock import patch

import debloat_tv


def app(app_id, removable='1'):
    return {'app_tizen_id': app_id, 'is_removable': removable}


class DebloatTests(unittest.TestCase):
    def test_only_reviewed_optional_apps_are_selected(self):
        apps = [app(item) for item in debloat_tv.ESSENTIAL]
        apps += [app('org.tizen.netflix-app'), app('com.samsung.tv.SecurityCenter'),
                 app('org.tizen.browser'), app('unknown.app')]
        self.assertEqual(debloat_tv.plan(apps), [app('org.tizen.netflix-app')])

    def test_missing_retained_app_stops_plan(self):
        with self.assertRaises(ValueError):
            debloat_tv.plan([app('org.tizen.netflix-app')])

    def test_nonremovable_app_is_not_selected(self):
        apps = [app(item) for item in debloat_tv.ESSENTIAL]
        apps.append(app('org.tizen.netflix-app', '0'))
        self.assertEqual(debloat_tv.plan(apps), [])

    def test_retained_unknown_and_injected_ids_never_reach_transport(self):
        with patch('debloat_tv._read_service') as transport:
            for target in (*debloat_tv.ESSENTIAL, 'unknown.app', 'bad; reboot'):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    debloat_tv.uninstall('10.20.30.40', target)
            transport.assert_not_called()

    def test_protected_store_ids_are_never_sent(self):
        with patch('debloat_tv._read_service') as transport:
            for target in ('3201910019365', '111299001912', 'bad; reboot'):
                with self.subTest(target=target), self.assertRaises(ValueError):
                    debloat_tv.uninstall('10.20.30.40', 'org.tizen.netflix-app', store_id=target)
            transport.assert_not_called()


if __name__ == '__main__':
    unittest.main()
