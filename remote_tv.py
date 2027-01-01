#!/usr/bin/env python3
"""Paired Samsung remote; explicit target, certificate pin and opt-in actions."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
import tempfile
import time
import urllib.parse

from target import private_ip

KEYS = {name: f'KEY_{name.upper()}' for name in
        ('home', 'menu', 'up', 'down', 'left', 'right', 'enter', 'return')}
APPS = {'prime': '3201910019365', 'youtube': '111299001912'}
STATE = Path(__file__).resolve().parent / '.tv-remote.json'

def load_state(host, pin):
    try:
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, 'r') as fp:
        info = os.fstat(fp.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PermissionError('Unsafe remote state file')
        raw = fp.read(4097)
    if len(raw) > 4096:
        raise ValueError('Oversized state')
    data = json.loads(raw)
    if data.get('host') != host or data.get('pin') != pin:
        raise ValueError('State belongs to another TV or certificate')
    token = data.get('token')
    if not isinstance(token, str) or not 1 <= len(token) <= 256:
        raise ValueError('Invalid pairing state')
    return data

def save_state(state):
    fd, name = tempfile.mkstemp(prefix='.tv-remote.', dir=STATE.parent)
    try:
        with os.fdopen(fd, 'w') as fp:
            json.dump(state, fp)
            fp.write('\n')
        os.replace(name, STATE)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def open_tls(host):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Explicit certificate comparison before HTTP.
    sock = socket.create_connection((private_ip(host), 8002), timeout=5)
    try:
        return context.wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise

def fingerprint(sock):
    return hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest()

def connect(host, pin, state, websocket):
    sock = open_tls(host)
    ws = None
    try:
        if not hmac.compare_digest(fingerprint(sock), pin):
            raise ValueError('Certificate pin mismatch')
        params = {'name': base64.b64encode(b'Samsung TV Tools').decode('ascii')}
        if state.get('token'):
            params['token'] = state['token']
        # The preconnected, verified TLS socket is the socket used for HTTP upgrade.
        # No proxy, no redirect, no token sent before fingerprint check.
        url = 'wss://' + host + ':8002/api/v2/channels/samsung.remote.control?'
        ws = websocket.create_connection(url + urllib.parse.urlencode(params),
            socket=sock, timeout=5, http_no_proxy=[host], redirect_limit=0)
        if ws.getstatus() != 101:
            raise ValueError('Remote upgrade rejected')
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            ws.settimeout(max(0.1, deadline - time.monotonic()))
            raw = ws.recv()
            if not raw or len(raw) > 1048576:
                raise ValueError('Invalid remote response')
            message = json.loads(raw)
            event = message.get('event')
            if event in ('ms.channel.unauthorized', 'ms.channel.timeOut'):
                raise PermissionError('TV refused remote authorization')
            if event == 'ms.channel.connect':
                token = message.get('data', {}).get('token')
                if token is not None:
                    token = str(token)
                    if not 1 <= len(token) <= 256:
                        raise ValueError('Invalid token length')
                    save_state({'host': host, 'pin': pin, 'token': token})
                return ws
        raise TimeoutError('TV pairing timeout')
    except BaseException:
        if ws is not None:
            ws.close()
        sock.close()
        raise

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tv-ip', default=os.environ.get('SAMSUNG_TV_IP'))
    parser.add_argument('--fingerprint', default=os.environ.get('SAMSUNG_TV_CERT_SHA256'))
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('action', choices=('certificate', 'pair', 'settings', 'prime', 'youtube', 'keys'))
    parser.add_argument('keys', nargs='*')
    args = parser.parse_args()
    try:
        host = private_ip(args.tv_ip)
    except ValueError as error:
        parser.error(str(error))
    if args.action != 'certificate':
        if not args.apply:
            parser.error('--apply is required for pairing and remote actions')
        if not args.fingerprint or not re.fullmatch(r'[0-9a-fA-F]{64}', args.fingerprint):
            parser.error('A confirmed certificate fingerprint is required')
    if args.action == 'keys':
        if not args.keys or any(key not in KEYS for key in args.keys):
            parser.error('Select valid navigation keys')
    elif args.keys:
        parser.error('Only keys accepts navigation arguments')
    try:
        if args.action == 'certificate':
            with open_tls(host) as sock:
                print(fingerprint(sock))
            return 0
        import websocket
        pin = args.fingerprint.lower()
        ws = connect(host, pin, load_state(host, pin), websocket)
        try:
            if args.action in APPS:
                ws.send(json.dumps({'method': 'ms.channel.emit', 'params': {
                    'event': 'ed.apps.launch', 'to': 'host',
                    'data': {'action_type': 'NATIVE_LAUNCH', 'appId': APPS[args.action]}}}))
            for key in (['menu'] if args.action == 'settings' else args.keys):
                ws.send(json.dumps({'method': 'ms.remote.control', 'params': {
                    'Cmd': 'Click', 'DataOfCmd': KEYS[key],
                    'Option': 'false', 'TypeOfRemote': 'SendRemoteKey'}}))
                time.sleep(0.3)
        finally:
            ws.close()
        print('Remote operation completed; verify the result on the TV.')
        return 0
    except Exception as error:
        print(f'Remote operation failed ({type(error).__name__}).', file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())
