"""No live sockets: public safety gates and certificate/token ordering."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import ssl
import tempfile
import unittest
from unittest.mock import Mock, patch
import debloat_tv
import check_tv
import inventory_tv
import remote_tv
import tv_control
from target import private_ip, NoRedirect

class Safety(unittest.TestCase):
    def test_only_private_literal_targets(self):
        for target in (None, '', 'example.com', '127.0.0.1', '169.254.0.1',
                       '8.8.8.8', 'fe80::1', '100.64.0.1', '10.1.2.3/foo'):
            with self.subTest(target=target), self.assertRaises(ValueError):
                private_ip(target)
        self.assertEqual(private_ip('10.20.30.40'), '10.20.30.40')

    def test_no_default_connection(self):
        for module in (check_tv, inventory_tv, debloat_tv, tv_control, remote_tv):
            args = ['tool', 'certificate'] if module is remote_tv else ['tool']
            with self.subTest(module=module), patch.dict(os.environ, {}, clear=True), \
                 patch('sys.argv', args), patch('socket.create_connection') as transport, \
                 contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                module.main()
            transport.assert_not_called()

    def test_apply_requires_single_explicit_id(self):
        with patch('sys.argv', ['tool', '--tv-ip', '10.20.30.40', '--apply']), \
             patch('debloat_tv.AppSession') as session, \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            debloat_tv.main()
        session.assert_not_called()

    def test_remote_mutation_gated_before_socket(self):
        with patch('sys.argv', ['tool', '--tv-ip', '10.20.30.40', 'pair']), \
             patch('remote_tv.open_tls') as tls, \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            remote_tv.main()
        tls.assert_not_called()

    def test_http_redirects_refused(self):
        self.assertIsNone(NoRedirect().redirect_request(None, None, 302, None, {}, 'http://8.8.8.8'))

    def test_tls_version_floor_set_before_wrap(self):
        with patch("remote_tv.socket.create_connection") as transport, \
             patch.object(ssl.SSLContext, "wrap_socket", autospec=True) as wrap:
            self.assertIs(remote_tv.open_tls("10.20.30.40"), wrap.return_value)
            context, raw_socket = wrap.call_args.args
            self.assertIs(raw_socket, transport.return_value)
            self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertEqual(wrap.call_args.kwargs["server_hostname"], "10.20.30.40")

    def test_cert_pin_checked_before_websocket_upgrade(self):
        package = Mock()
        with patch('remote_tv.open_tls') as tls, self.assertRaises(ValueError):
            tls.return_value.getpeercert.return_value = b'synthetic-cert'
            remote_tv.connect('10.20.30.40', '0'*64, {'token':'synthetic'}, package)
        package.create_connection.assert_not_called()
        tls.return_value.close.assert_called_once()

    def test_verified_transport_and_state_permissions(self):
        package = Mock()
        ws = package.create_connection.return_value
        ws.getstatus.return_value = 101
        ws.recv.return_value = json.dumps({'event':'ms.channel.connect', 'data':{'token':'synthetic'}})
        pin = hashlib.sha256(b'synthetic-cert').hexdigest()
        with tempfile.TemporaryDirectory() as tmp, patch('remote_tv.STATE', Path(tmp)/'state'), \
             patch('remote_tv.open_tls') as tls:
            tls.return_value.getpeercert.return_value = b'synthetic-cert'
            self.assertIs(remote_tv.connect('10.20.30.40', pin, {'token':'old'}, package), ws)
            self.assertEqual(stat.S_IMODE(remote_tv.STATE.stat().st_mode), 0o600)
            self.assertEqual(remote_tv.load_state('10.20.30.40', pin)['token'], 'synthetic')
            with self.assertRaises(ValueError):
                remote_tv.load_state('10.20.30.41', pin)
            self.assertIs(package.create_connection.call_args.kwargs['socket'], tls.return_value)
            self.assertEqual(package.create_connection.call_args.kwargs['redirect_limit'], 0)

    def test_state_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp, patch('remote_tv.STATE', Path(tmp)/'state'):
            other = Path(tmp)/'other'; other.write_text('not credentials')
            remote_tv.STATE.symlink_to(other)
            with self.assertRaises(OSError):
                remote_tv.load_state('10.20.30.40', '0'*64)

    def test_status_only_retains_selected_fields(self):
        with patch('tv_control.read_json', side_effect=[
            {'device':{'PowerState':'on', 'identifier':'private'}},
            {'running':True, 'visible':False, 'identifier':'private'},
            {'running':False, 'visible':False, 'identifier':'private'}]):
            result = tv_control.status('10.20.30.40')
        self.assertNotIn('private', json.dumps(result))
