# sec-signed-urls

HMAC-SHA256 expiring download/upload URL signer and verifier with scope and IP binding.
A Python package for application security and software supply-chain safety that runs locally, with a test suite designed to pass completely offline.

## Problem

Pre-signed URLs must expire and stay bound to their intended operation. This signer binds method, path, expiry, scope, and optional client IP into one signature.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Sign a URL:

```bash
export SIGNED_URL_SECRET='replace-with-a-long-secret'
sec-signed-urls sign https://files.example.com/a.pdf --scope download --ttl-seconds 3600
```

3. Verify it:

```bash
sec-signed-urls verify "$SIGNED_URL" --scope download --json
```

## Architecture

The canonical string is `METHOD\nPATH\nEXPIRES\nSCOPE\nIP`. Verification recomputes the HMAC in constant time and checks expiry, scope, and IP binding before accepting.

## Usage

```python
from sec_signed_urls import sign_url, verify_url

url = sign_url(
    secret, "GET", "https://files.example.com/a.pdf", expires_at=1893456000, scope="download"
)
print(verify_url(secret, "GET", url, scope="download"))
```

CLI commands: `sign URL [--method M] [--ttl-seconds N] [--scope S] [--ip IP]` and `verify URL [--method M] [--scope S] [--ip IP] [--json]`. The secret is read from `--secret-env` (default `SIGNED_URL_SECRET`).

## License

Apache-2.0. See [LICENSE](LICENSE).
