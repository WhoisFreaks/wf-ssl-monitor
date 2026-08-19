#!/usr/bin/env python3
"""
check_expiry_stdlib.py - The zero-dependency version.

This is the approach almost every "check SSL expiry in Python" tutorial shows.
It works, it's free, and for a handful of reachable hosts it's all you need.

Run it against a few awkward hosts and you'll see where it stops working:

    python check_expiry_stdlib.py badssl.com expired.badssl.com \
        self-signed.badssl.com untrusted-root.badssl.com does-not-resolve.example

Known limits, all of which show up in that run:
  * self-signed / untrusted certs raise SSLCertVerificationError before you can
    read the cert at all
  * disabling verification to read it anyway makes getpeercert() return {}
  * only the leaf is visible - an expiring intermediate is invisible here
  * you check from wherever this runs, so egress filtering or geo-blocking lies
    to you
  * one host at a time unless you add concurrency yourself
"""

from __future__ import annotations

import socket
import ssl
import sys
from datetime import datetime, timezone

PORT = 443
TIMEOUT = 5


def get_leaf_cert(host: str, port: int = PORT, timeout: int = TIMEOUT) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        # server_hostname sets SNI. Without it you may get the wrong vhost's cert.
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert()


def days_left(cert: dict) -> int:
    # getpeercert() gives dates like "Sep  1 07:47:19 2026 GMT"
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    not_after = not_after.replace(tzinfo=timezone.utc)
    # datetime.utcnow() is deprecated in 3.12 - use an aware datetime instead.
    return (not_after - datetime.now(timezone.utc)).days


def main(hosts: list[str]) -> int:
    worst = 0
    for host in hosts:
        try:
            cert = get_leaf_cert(host)
            issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
            print(f"{host:32} {days_left(cert):>5}d  {cert['notAfter']}  "
                  f"{issuer.get('organizationName', '?')}")
        except ssl.SSLCertVerificationError as exc:
            print(f"{host:32}   n/a  verification failed: {exc.verify_message}")
            worst = max(worst, 2)
        except (socket.timeout, TimeoutError):
            print(f"{host:32}   n/a  timed out after {TIMEOUT}s")
            worst = max(worst, 2)
        except (socket.gaierror, ConnectionError, ssl.SSLError, OSError) as exc:
            print(f"{host:32}   n/a  {type(exc).__name__}: {exc}")
            worst = max(worst, 2)
    return worst


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    sys.exit(main(sys.argv[1:]))