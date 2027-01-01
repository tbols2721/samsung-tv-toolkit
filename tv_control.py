#!/usr/bin/env python3
"""Read normal app visibility and power-state status; no commands are sent."""
import argparse
import json
import os
import urllib.request
from target import private_ip, NoRedirect

APPS = {'prime': '3201910019365', 'youtube': '111299001912'}

def read_json(host, path, timeout=3):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(f'http://{private_ip(host)}:8001{path}', timeout=timeout) as response:
        raw = response.read(65537)
    if len(raw) > 65536:
        raise ValueError('Oversized status reply')
    return json.loads(raw)

def status(host):
    power = read_json(host, '/api/v2/')['device'].get('PowerState', 'unknown')
    apps = {}
    for label, app_id in APPS.items():
        data = read_json(host, '/api/v2/applications/' + app_id)
        apps[label] = {key: data.get(key) for key in ('running', 'visible')}
    return {'power': power, 'apps': apps}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tv-ip', default=os.environ.get('SAMSUNG_TV_IP'))
    args = parser.parse_args()
    try:
        host = private_ip(args.tv_ip)
    except ValueError as error:
        parser.error(str(error))
    try:
        print(json.dumps(status(host), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({'error_type': type(error).__name__}))
        return 1
    return 0
if __name__ == '__main__':
    raise SystemExit(main())
