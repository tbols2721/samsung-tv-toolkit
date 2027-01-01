#!/usr/bin/env python3
"""Remove only inventoried, explicitly allowlisted optional apps from this TV.

Defaults to a plan. --apply uses the ordinary SDB vd_appuninstall operation,
then rereads the inventory to verify each removal. Never uses root or pkgcmd
fallbacks, and never deletes files. Prime Video and YouTube must remain present.
"""
import argparse
import os
from target import private_ip
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import re
import sys

from check_tv import error_text
from inventory_tv import AppSession, _read_service, parse_apps

ESSENTIAL = {'org.tizen.primevideo', '9Ur5IzDKqV.TizenYouTube'}
# Example allowlist of optional app IDs; unknown apps are preserved.
OPTIONAL = {
    'AQKO41xyKP.AmazonAlexa', 'CmeyUlnhYY.LunaWebApp',
    'com.samsung.tv.aria-video', 'com.samsung.tv.bixby-promotion',
    'MCmYXNxgcu.DisneyPlus', 'HupEmjIB4I.Glance',
    'com.samsung.tv.google-photos-ui', 'LBUAQX1exg.Hulu',
    'zigzSWa1hy.InstagramAirwave', '9TYrsHWbaB.klyq',
    'org.tizen.netflix-app', 'gzcc4LRFBF.Peacock', 'RBElmUtjfo.PerplexityAI',
    'jAfAs7yVDX.TheSix', 'com.samsung.tv.samsung-health',
    'yL49PNFmjW.PromotionApp', 'ZmmGjO6VKO.slingtv', 'rJeHak5zRg.Spotify',
    '3KA0pm7a7V.TubiTV', '4VlIBiGWKj.samsungshell', 'GHI3a0zMSx.XboxGamePass',
    'PvWgqxV3Xa.YouTubeTV',
}


def plan(apps, only=None):
    ids = {app['app_tizen_id'] for app in apps}
    if not ESSENTIAL <= ids:
        raise ValueError('Prime Video and YouTube must both be present before any removals')
    targets = OPTIONAL if only is None else {only}
    if not targets <= OPTIONAL or targets & ESSENTIAL:
        raise ValueError('Removal target is not in the reviewed optional-app allowlist')
    return [app for app in apps if app['app_tizen_id'] in targets
            and app.get('is_removable') == '1']


def uninstall(host, app_id, timeout=20, session=None, store_id=None):
    if app_id not in OPTIONAL or app_id in ESSENTIAL or not re.fullmatch(r'[A-Za-z0-9._-]+', app_id):
        raise ValueError('App ID is not an allowed removal target')
    if store_id is not None:
        raise ValueError('Invalid or protected store app ID')
    service = f'shell:0 vd_appuninstall {app_id}'
    if session is not None:
        return session.read_service(service, timeout)
    return _read_service(host, timeout, service)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tv-ip', default=os.environ.get('SAMSUNG_TV_IP'))
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--only', choices=sorted(OPTIONAL))
    args = parser.parse_args()
    try:
        tv_ip = private_ip(args.tv_ip)
    except ValueError as error:
        parser.error(str(error))
    if args.apply and not args.only:
        parser.error('--apply requires one --only app ID')
    report = {'checked_at_utc': datetime.now(timezone.utc).isoformat(),
              'tv_ip': tv_ip, 'apply': args.apply, 'operations': []}

    connections = ExitStack()
    try:
        session = connections.enter_context(AppSession(tv_ip, 15))
        apps = parse_apps(session.read_service('shell:0 vd_applist'))
        targets = plan(apps, args.only)
        print(json.dumps({'planned_count': len(targets),
                          'apps': [{'app_title': app.get('app_title'), 'app_tizen_id': app['app_tizen_id']} for app in targets],
                          'target': tv_ip}, indent=2), flush=True)
        if not args.apply:
            return 0
        for app in targets:
            app_id = app['app_tizen_id']
            entry = {'app_title': app['app_title'], 'app_tizen_id': app_id,
                     'state': 'attempting'}
            report['operations'].append(entry)
            # Do not retry a mutation if the reply is lost or uncertain.
            entry['command_identifier'] = app_id
            reply = uninstall(tv_ip, app_id, session=session)
            # Replies are ordinary package-manager status text, bounded by the
            # transport. Keep only their success/failure classification.
            entry['reply_bytes'] = len(reply.encode())
            entry['reply_status_codes'] = re.findall(
                r'(?:failed|error|result)\s*(?::|=)?\s*\[?-?\d+\]?', reply, re.I)
            entry['reply_refusal'] = next((phrase for phrase in (
                'can not uninstall app', 'cannot uninstall app', 'permission denied',
                'not installed', 'not found', 'not allowed') if phrase in reply.lower()), None)
            entry['reply_class'] = ('failure' if re.search(r'fail|error|denied|can not|cannot', reply, re.I)
                                    else 'success' if re.search(r'success|succeed', reply, re.I)
                                    else 'unknown')
            apps = parse_apps(session.read_service('shell:0 vd_applist'))
            remaining = {item['app_tizen_id'] for item in apps}
            if not ESSENTIAL <= remaining:
                raise RuntimeError('A retained app is missing; stopped all further operations')
            entry['state'] = 'removed_verified' if app_id not in remaining else 'still_present'
            print(json.dumps(entry), flush=True)
            if entry['state'] != 'removed_verified':
                raise RuntimeError('TV did not remove the app; stopped without forcing removal')
        report['result'] = 'completed'
        return 0
    except (OSError, ValueError, RuntimeError) as error:
        report['error'] = error_text(error)
        print(json.dumps({'error': report['error'], 'target': tv_ip, 'operations': report['operations']}, indent=2), file=sys.stderr)
        return 1
    finally:
        connections.close()


if __name__ == '__main__':
    raise SystemExit(main())
