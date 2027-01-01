#!/usr/bin/env python3
"""Read one Samsung TV's identity and SDB capabilities; never modify it.

No third-party packages, network scanning, installation, or remote shell commands.
SDB framing reference: https://github.com/RoboA-PLAYZ/blue-penny/blob/main/docs/tizen-sdb-protocol.md
"""
import argparse
from target import private_ip, NoRedirect
import os
import json
import socket
import struct
import sys
import time
import urllib.request

HEADER = struct.Struct('<6I')
MAX_FRAME = 262144
SAFE_CAPABILITIES = {
    'platform_version', 'cpu_arch', 'profile_name', 'secure_protocol',
    'intershell_support', 'sdbd_rootperm', 'rootonoff_support',
    'filesync_support', 'appcmd_support',
}


def packet(command, arg0, arg1, payload=b''):
    code = int.from_bytes(command, 'little')
    return HEADER.pack(code, arg0, arg1, len(payload), sum(payload) & 0xffffffff,
                       code ^ 0xffffffff) + payload


def receive_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('SDB response deadline exceeded')
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError('TV closed the development connection')
        data.extend(chunk)
    return bytes(data)


def receive(sock, deadline):
    command, arg0, arg1, size, checksum, magic = HEADER.unpack(
        receive_exact(sock, HEADER.size, deadline))
    if magic != command ^ 0xffffffff or size > MAX_FRAME:
        raise ValueError('Invalid SDB header or oversized response')
    payload = receive_exact(sock, size, deadline)
    if sum(payload) & 0xffffffff != checksum:
        raise ValueError('Invalid SDB checksum')
    return command.to_bytes(4, 'little'), arg0, arg1, payload


def parse_capabilities(payload):
    if len(payload) < 2:
        raise ValueError('Missing SDB capability length prefix')
    size = struct.unpack('<H', payload[:2])[0]
    if len(payload) != size + 2:
        raise ValueError('Unexpected SDB capability length')
    result = {}
    for line in payload[2:].decode('utf-8').rstrip('\0').splitlines():
        key, separator, value = line.partition(':')
        if separator and key.strip() in SAFE_CAPABILITIES:
            result[key.strip()] = value.strip()
    if not result:
        raise ValueError('No recognized capability fields returned')
    return result


def read_capabilities(host, timeout):
    with socket.create_connection((host, 26101), timeout=timeout) as sock:
        deadline = time.monotonic() + timeout
        sock.sendall(packet(b'CNXN', 0x00100000, MAX_FRAME, b'host::\0'))
        command, _, _, _ = receive(sock, deadline)
        if command == b'AUTH':
            raise PermissionError('TV requested authentication; this probe does not bypass it')
        if command != b'CNXN':
            raise ValueError('TV did not accept the SDB handshake')
        sock.sendall(packet(b'OPEN', 1, 0, b'capability:\0'))
        command, remote, local, _ = receive(sock, deadline)
        if command == b'CLSE':
            raise PermissionError('TV refused the read-only capability service')
        if command != b'OKAY' or local != 1 or remote == 0:
            raise ValueError('Unexpected SDB stream acknowledgement')
        data = bytearray()
        while True:
            command, sender, recipient, payload = receive(sock, deadline)
            if (sender, recipient) != (remote, 1):
                raise ValueError('SDB response belongs to another stream')
            if command == b'WRTE':
                data.extend(payload)
                if len(data) > 65537:
                    raise ValueError('Oversized capability response')
                sock.sendall(packet(b'OKAY', 1, remote))
                if len(data) >= 2:
                    expected = struct.unpack('<H', data[:2])[0] + 2
                    if len(data) >= expected:
                        result = parse_capabilities(bytes(data))
                        sock.sendall(packet(b'CLSE', 1, remote))
                        return result
            elif command == b'CLSE':
                sock.sendall(packet(b'CLSE', 1, remote))
                return parse_capabilities(bytes(data))
            else:
                raise ValueError('Unexpected SDB response command')


def error_text(error):
    return type(error).__name__


def inspect(host, timeout):
    report = {'host': socket.gethostname(), 'tv_ip': host}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect((host, 8001))  # Route selection only; sends no UDP data.
            report['controller_ip_for_developer_mode'] = route.getsockname()[0]
    except OSError as error:
        report['route_error'] = error_text(error)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(f'http://{host}:8001/api/v2/', timeout=timeout) as response:
            raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError('Oversized identity response')
        device = json.loads(raw)['device']
        report['device'] = {key: device.get(key) for key in (
            'modelName', 'model', 'OS', 'firmwareVersion', 'developerMode', 'developerIP')}
    except (OSError, ValueError, KeyError, TypeError) as error:
        report['identity_error'] = error_text(error)
    else:
        if str(device.get('developerMode')).lower() not in ('1', 'true'):
            report['next_step'] = 'Enable Developer Mode with the controller IP above, then reboot the TV and rerun.'
            return report, 2
    # HTTP and SDB are independent services.
    try:
        report['sdb_capabilities'] = read_capabilities(host, timeout)
        report['access_verified'] = 'SDB capability service only; no shell or root access tested.'
        return report, 0
    except (OSError, ValueError) as error:
        report['sdb_error'] = error_text(error)
        return report, 1 if 'identity_error' in report else 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tv_ip', nargs='?', default=os.environ.get('SAMSUNG_TV_IP'))
    parser.add_argument('--timeout', type=float, default=5)
    args = parser.parse_args()
    try:
        address = private_ip(args.tv_ip)
        if not 0 < args.timeout <= 30:
            raise ValueError('Timeout must be between 0 and 30 seconds')
    except ValueError as error:
        parser.error(str(error))
    report, status = inspect(str(address), args.timeout)
    print(json.dumps(report, indent=2))
    return status


if __name__ == '__main__':
    sys.exit(main())
