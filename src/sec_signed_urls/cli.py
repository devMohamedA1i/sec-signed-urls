"""CLI for sec-signed-urls."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .core import sign_url, verify_url


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-signed-urls", description="Sign and verify expiring URLs."
    )
    sub = p.add_subparsers(dest="command", required=True)
    sign = sub.add_parser("sign", help="sign a URL")
    sign.add_argument("url")
    sign.add_argument("--method", default="GET")
    sign.add_argument("--ttl-seconds", type=int, default=3600)
    sign.add_argument("--scope", default="")
    sign.add_argument("--ip", default="")
    verify = sub.add_parser("verify", help="verify a signed URL")
    verify.add_argument("url")
    verify.add_argument("--method", default="GET")
    verify.add_argument("--scope", default="")
    verify.add_argument("--ip", default="")
    verify.add_argument("--json", action="store_true")
    p.add_argument("--secret-env", default="SIGNED_URL_SECRET")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    secret = os.environ.get(args.secret_env, "")
    if not secret:
        print(f"error: {args.secret_env} is not set", file=sys.stderr)
        return 1
    try:
        if args.command == "sign":
            print(
                sign_url(
                    secret,
                    args.method,
                    args.url,
                    int(time.time()) + args.ttl_seconds,
                    args.scope,
                    args.ip,
                )
            )
            return 0
        result = verify_url(secret, args.method, args.url, scope=args.scope, ip=args.ip)
        print(
            json.dumps(result.to_dict(), indent=2)
            if args.json
            else f"ok={result.ok} reason={result.reason}"
        )
        return 0 if result.ok else 1
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
