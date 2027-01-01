"""Explicit RFC1918 IPv4 target only; never follow HTTP redirects."""
import ipaddress
import urllib.request

def private_ip(value):
    try:
        address = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise ValueError('Specify an owned TV private LAN IPv4 address') from None
    if not any(address in ipaddress.IPv4Network(network) for network in (
            '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Specify an owned TV private LAN IPv4 address')
    return str(address)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
