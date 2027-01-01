#!/usr/bin/env python3
"""Read Samsung TV apps using only the fixed SDB '0 vd_applist' query.

No arbitrary commands, app launches, file transfers, or removal operations.
Command reference: Apps2Samsung.Core/Sdb/InProcessSdbEngine.cs in
https://github.com/Apps2Samsung/Apps2Samsung .
"""
import argparse
from target import private_ip, NoRedirect
import os
import json
import re
import socket
import time

from check_tv import MAX_FRAME, error_text, packet, receive

MAX_LISTING = 2 * 1024 * 1024
FIELD = re.compile(r'^\s*-{3,}\s*([^\s=]+)\s*=\s*(.*?)\s*-{3,}\s*$')
SAFE_FIELDS = {'app_title', 'app_id', 'app_tizen_id', 'app_version',
               'is_removable', 'app_size'}


class AppSession:
    """One sequential SDB connection; avoids reconnect churn between commands."""
    def __init__(self, host, timeout=15):
        self.host = host
        self.timeout = timeout
        self.next_local = 1

    def __enter__(self):
        self.sock = socket.create_connection((self.host, 26101), timeout=self.timeout)
        try:
            self.sock.sendall(packet(b'CNXN', 0x00100000, MAX_FRAME, b'host::\0'))
            command, _, _, _ = receive(self.sock, time.monotonic() + self.timeout)
            if command == b'AUTH':
                raise PermissionError('TV requested authentication; not bypassed')
            if command != b'CNXN':
                raise ValueError('TV did not accept the SDB handshake')
        except BaseException:
            self.sock.close()
            raise
        return self

    def __exit__(self, *args):
        self.sock.close()

    def read_service(self, service, timeout=15):
        sock = self.sock
        local_id = self.next_local
        self.next_local += 1
        deadline = time.monotonic() + timeout
        sock.sendall(packet(b'OPEN', local_id, 0, service.encode('ascii') + b'\0'))
        command, remote, local, _ = receive(sock, deadline)
        if command == b'CLSE':
            raise PermissionError('TV refused the requested app service')
        if command != b'OKAY' or local != local_id or remote == 0:
            raise ValueError('Unexpected SDB stream acknowledgement')
        data = bytearray()
        while True:
            command, sender, recipient, payload = receive(sock, deadline)
            # This TV ends shell-service streams with CLSE(0, local), even
            # after accepting OPEN with a nonzero remote ID. Data must still
            # match both IDs; a zero-ID close must name our local stream.
            zero_id_close = command == b'CLSE' and sender == 0 and recipient == local_id
            if (sender, recipient) != (remote, local_id) and not zero_id_close:
                raise ValueError(f'SDB response belongs to another stream: '
                                 f'command={command!r}, ids={(sender, recipient)}, '
                                 f'expected={(remote, local_id)}, bytes={len(payload)}')
            if command == b'WRTE':
                data.extend(payload)
                if len(data) > MAX_LISTING:
                    raise ValueError('Oversized app-list response')
                sock.sendall(packet(b'OKAY', local_id, remote))
            elif command == b'CLSE':
                sock.sendall(packet(b'CLSE', local_id, remote))
                return bytes(data).decode('utf-8')
            else:
                raise ValueError('Unexpected SDB response command')


def _read_service(host, timeout, service):
    with AppSession(host, timeout) as session:
        return session.read_service(service, timeout)


def read_app_listing(host, timeout):
    return _read_service(host, timeout, 'shell:0 vd_applist')


def parse_apps(text):
    apps = []
    current = {}

    def flush():
        if current.get('app_tizen_id'):
            apps.append(dict(current))
        current.clear()

    for line in text.replace('\r', '').splitlines():
        if '=' not in line and '----' in line and not line.replace('-', '').strip():
            flush()
        match = FIELD.match(line)
        if match and match[1] in SAFE_FIELDS:
            key, value = match[1], match[2]
            if key in current and current[key] != value:
                # Preserve uncertainty rather than letting the last value win.
                # Do not expose raw replies or application IDs in the error.
                raise ValueError('Conflicting application field in listing')
            current[key] = value
    flush()
    count = re.search(r'apps count:\s*(\d+)\b', text)
    if not apps and not (count and int(count[1]) == 0):
        # Do not expose unknown/raw replies, which may contain identifiers.
        raise ValueError('TV did not return a recognized application listing')
    if count and int(count[1]) != len(apps):
        raise ValueError('App count does not match parsed listing')
    ids = [app['app_tizen_id'] for app in apps]
    if len(set(ids)) != len(ids):
        raise ValueError('Duplicate application IDs in listing')
    return sorted(apps, key=lambda app: app.get('app_title', '').casefold())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tv_ip', nargs='?', default=os.environ.get('SAMSUNG_TV_IP'))
    parser.add_argument('--timeout', type=float, default=15)
    args = parser.parse_args()
    try:
        address = private_ip(args.tv_ip)
        if not 0 < args.timeout <= 30:
            raise ValueError('Timeout must be between 0 and 30 seconds')
    except ValueError as error:
        parser.error(str(error))
    try:
        apps = parse_apps(read_app_listing(str(address), args.timeout))
    except (OSError, ValueError) as error:
        print(json.dumps({'tv_ip': str(address), 'inventory_error': error_text(error)}, indent=2))
        return 1
    print(json.dumps({'tv_ip': str(address), 'app_count': len(apps), 'apps': apps}, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
