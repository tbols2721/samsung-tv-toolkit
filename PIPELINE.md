# Build, test, security and deployment pipeline

## Scope

Samsung TV Toolkit. Local owner-authorized tools for supported Samsung Tizen TVs. CI is synthetic and must never send LAN or TV traffic.

Source of truth: [workflow](.github/workflows/security.yml), [README](README.md) and [agent guidance](AGENTS.md). Commands below are for a disposable development checkout unless marked as an approved user deployment.

## Triggers and checks

The workflow runs on pull requests, pushes to `main`, and manual workflow dispatch. `offline` (Ubuntu 24.04, 10 min): checkout, Gitleaks, pinned uv 0.12.23 setup with checksums/no cache, ShellCheck, source parser/Ruff, exact optional WebSocket dependency audit, mocked tests, SARIF self-test. `static` / `CodeQL source analysis` (Ubuntu 24.04, 20 min): Python no-build security-extended security analysis and local gate.

The default branch is `main`. GitHub's active Verified merge checks ruleset requires an up-to-date PR with `offline`, `CodeQL source analysis` successful and resolved review threads. Default branch deletion and non-fast-forward updates are blocked. The immutable version-tag ruleset blocks updates and deletion of tags matching `v*`, `rust-v*` and numeric-leading names. These rules have no bypass actors. Use the normal PR workflow; do not force-push or bypass a check.

## Prerequisites and local verification

Python 3.10+, Git, Bash, curl, tar, sha256sum, uv/uvx, ShellCheck and network access to trusted public scanner/advisory sources. Production requires an owner-authorized private-LAN TV; optional remote dependency is installed in a venv. `SAMSUNG_TV_IP` is a local user environment variable, not an Actions secret. Pairing state is deliberately ignored and private, not a CI input.

Use an isolated checkout at the reviewed commit, not the installed checkout. Install missing CI dependencies only in a disposable development environment, not on an active owner device. These checks are hardware-free; never run setup or live control commands as tests.

```bash
bash .github/ci/secret-scan.sh
python3 -B .github/ci/check-source.py
uvx --from pip-audit==2.10.0 pip-audit -r requirements-remote.txt --no-deps --disable-pip
python3 -B -m unittest discover -v
python3 -B .github/ci/test-sarif.py
```

## What the checks establish

`bash .github/ci/secret-scan.sh` downloads Gitleaks 8.30.1 over HTTPS into a temporary directory, verifies its pinned SHA-256, scans the committed `git archive HEAD` snapshot with built-in rules and 100% redaction, then removes the temporary directory. It does not scan all Git history, ignored files or submodule contents. Never paste secret scanner output or add suppressions to clear a finding.

`python3 -B .github/ci/check-source.py` reads tracked regular files only, parses Python (including extensionless Python scripts) with AST, runs shell syntax and ShellCheck at error severity, and runs Ruff 0.17.4 for S102, S307, S602, S605. It never imports or executes the script entry points.

The audit covers the pinned optional dependency in `requirements-remote.txt`, not runner OS packages or real TLS/WebSocket hardware integration. `CodeQL source analysis` initializes the pinned CodeQL Action with `security-extended`, `CODEQL_ACTION_DIFF_INFORMED_QUERIES=false`, and scans the full configured source scope. SARIF stays in the runner's temporary directory; upload and database upload are disabled. The gate in `.github/ci/check-sarif.py` rejects high severity (security severity ≥ 7.0), effective error-level findings, and invalid/unresolved scanner results. `test-sarif.py` tests the gate. No rule suppression or threshold reduction is a valid way to clear failure.

Mock tests exercise target validation, mutation gates, refused/uncertain results, and transport responses. Real remote commands, pairing, app removal and launches are not exercised.

## Release and deployment

No repo-configured Actions secret is referenced in these workflows. Job permissions are `contents: read`; checkout does not persist credentials. The workflows fetch public CI tools and, where specified, runner packages. No release or deploy job, signing secret, publish credential, uploaded binary, or remote update is declared. Repository secret existence outside workflow references is not asserted.

A main merge publishes tools only. Inspect the [README](README.md) for separate read-only plan and explicit `--apply` operations, trusted private target and TLS certificate verification before token use. App-removal and pairing are manual, owner-authorized steps; verify outcomes on the screen. Never weaken certificate validation or assume support on other firmware.

## Failure handling and rollback

Inspect the failed job and its exact commit in Actions, fix the underlying issue on a branch, then rerun the full required checks. Scanner failures or missing output are not a pass; review any credential exposure outside logs and revoke compromised credentials if confirmed. Revert source through reviewed PR. Stop on authentication refusal, uncertain TV response, unexpected app ID or certificate mismatch. A removed app may lose settings/data; reinstallation is a TV-specific operation, not a guaranteed rollback. Changed certificates require independent verification and renewed pairing rather than bypass. No real IP, token, device identifier, screen, or private network output belongs in Git.

## Evidence and limits

Review the exact PR and main workflow runs when releasing or deploying. Green automation establishes only the checks described above, not a working installed device. No real hardware access, live service modification or private test data is required for this pipeline. This page describes the checked-in workflows and rules as reviewed on 2027-01-01; update it with changes to those contracts.
