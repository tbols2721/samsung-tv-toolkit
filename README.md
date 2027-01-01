# Samsung TV Tools

Small Python command-line tools for an owner-authorized Samsung Tizen TV on a trusted private LAN. Firmware and regional support vary. These tools are experimental, not an official Samsung product.

## Requirements and limits

- Python 3.10 or later; install the optional paired remote dependency with `python3 -m pip install -r requirements-remote.txt` in a virtual environment.
- Use the IPv4 address of your own TV. No address is selected by default. Do not expose TV services to the Internet.
- Normal TV Developer Mode may be required for SDB inventory and app removal. See [Samsung TV developer documentation](https://developer.samsung.com/smarttv/develop/getting-started/using-sdk/tv-device.html). If the TV refuses authentication or a service, stop. These tools do not bypass authentication.
- HTTP and SDB may be unencrypted and do not authenticate the TV. Work only on an isolated, trusted network. Output can contain local device information: keep it private.

## Read-only checks

Set `SAMSUNG_TV_IP` to the address of your own TV in your shell, or enter it explicitly with the supported address argument.

```sh
python3 check_tv.py
python3 inventory_tv.py
python3 tv_control.py
python3 debloat_tv.py
```

The checks report service availability and selected device information. Inventory requests only the normal application listing. Control reports power and app visibility; a running app need not be visible. Debloat shows candidate apps without removing them.

## Optional app removal

Inspect the plan first. App IDs and the firmware's removable flag must match. The tool retains Prime Video and YouTube and never removes unknown app IDs. Remove one allowlisted app only:

```sh
python3 debloat_tv.py --only org.tizen.netflix-app
python3 debloat_tv.py --only org.tizen.netflix-app --apply
```

This may remove app settings or local data; make sure you know how to reinstall the app first. A removal refusal or uncertain response stops the operation. No privileged fallback is attempted. Verify the inventory and screen afterward. This does not remove advertising served inside apps.

## Optional paired remote

```sh
python3 remote_tv.py certificate
```

The output is an **unverified** SHA-256 certificate fingerprint. Confirm it through a trusted setup before using it; on first use, an untrusted LAN can impersonate a TV. Set `SAMSUNG_TV_CERT_SHA256` to the confirmed fingerprint in your shell, then pair explicitly:

```sh
python3 remote_tv.py --apply pair
python3 remote_tv.py --apply keys home
python3 remote_tv.py --apply prime
```

Allow pairing on the TV screen. The pinned certificate is checked on the actual TLS socket before sending a saved pairing token. The token is stored in a Git-ignored local mode-0600 file tied to the target and certificate. Do not share it or commit it. For a changed TV/certificate, independently verify the replacement and remove the local state before pairing again. Verify all navigation and app launches on-screen. Unsupported services may refuse the request.

No root, service-menu, arbitrary-command, exploit, automatic power-cycle, DNS interception, or network-scanning features are included.

## Development and tests

```sh
python3 -m unittest discover -v
```

Tests use synthetic transport responses and local temporary files. No real TV, LAN, credentials, actual app launch or app removal was tested for this edition. The optional WebSocket dependency integration is not exercised by these mocks.

Protocol references retained from the implementation:
- [SDB protocol framing](https://github.com/RoboA-PLAYZ/blue-penny/blob/main/docs/tizen-sdb-protocol.md)
- [Apps2Samsung](https://github.com/Apps2Samsung/Apps2Samsung): app inventory and paired remote protocol references.

No project-wide license grant is included.

## Automated security checks

CI scans the committed snapshot with checksum-verified, redacted Gitleaks (not Git history). It parses tracked Python and shell code, runs Ruff's four unsafe-execution checks and ShellCheck error-level diagnostics. CodeQL covers ordinary Python source files and blocks high-severity or error-level results; extended or extensionless scripts are covered by the explicit syntax and Ruff checks, not a complete source audit. Synthetic tests run without hardware. The paired remote explicitly requires TLS 1.2 or newer before comparing the confirmed certificate fingerprint. The pinned optional websocket-client dependency is audited against the public advisory database. The package currently has no required third-party dependencies; the scanner does not audit system packages. No live TV traffic is sent.
