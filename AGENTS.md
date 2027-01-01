# Repository guidance

- Work in an isolated checkout; preserve existing behavior, licenses, source pins, and local data.
- Run `python3 -B -m unittest discover -v` for mocked network and mutation-gate tests; audit `requirements-remote.txt` with the CI's pinned pip-audit. Do not contact any TV, pair a remote, read a real token, or remove an app without explicit authorization. Preserve explicit private-address targeting and certificate verification before remote-token use.
- Run `python3 -B .github/ci/check-source.py` with the same shell/Ruff tools as CI. Do not import or execute installation scripts for syntax checks.
- Pin third-party GitHub Actions to reviewed commits; use read-only CI permissions and redacted secret checks. Never bypass failing tests or advisories. Document test scope and limitations; publish only verified changes after review.
- Keep credentials, device identifiers, local paths, personal logs and private environment details out of commits.
