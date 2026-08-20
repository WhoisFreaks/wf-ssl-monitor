#!/usr/bin/env python3
"""
ssl_monitor.py - Check TLS certificate expiry for a list of domains using the
WhoisFreaks SSL Certificate API, and alert before anything expires.

Checks the FULL certificate chain, not just the leaf, so an expiring
intermediate does not slip past you.

Usage:
    export WHOISFREAKS_API_KEY="your_key"
    python ssl_monitor.py domains.txt
    python ssl_monitor.py domains.txt --warn 30 --crit 7 --slack
    python ssl_monitor.py example.com github.com --verbose

Exit codes (Nagios-style, so cron and CI can act on them):
    0 = all good
    1 = at least one warning
    2 = at least one critical or already-expired cert
    3 = at least one lookup failed
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

API_URL = "https://api.whoisfreaks.com/v1.0/ssl/live"

# Free tier allows 10 requests/minute on live endpoints. Paid plans go higher.
DEFAULT_RPM = 10
DEFAULT_WORKERS = 4
DEFAULT_TIMEOUT = 20

STATUS_OK = "OK"
STATUS_WARN = "WARNING"
STATUS_CRIT = "CRITICAL"
STATUS_EXPIRED = "EXPIRED"
STATUS_ERROR = "ERROR"


# --------------------------------------------------------------------------
# Rate limiting
# --------------------------------------------------------------------------

class RateLimiter:
    """Spaces requests out so we stay under the plan's requests-per-minute cap."""

    def __init__(self, rpm: int):
        self.min_interval = 60.0 / rpm if rpm > 0 else 0.0
        self._lock = threading.Lock()
        self._next_slot = 0.0

    def acquire(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            wait = self._next_slot - now
            if wait > 0:
                time.sleep(wait)
                now = time.monotonic()
            self._next_slot = max(now, self._next_slot) + self.min_interval


# --------------------------------------------------------------------------
# Date parsing
# --------------------------------------------------------------------------

def parse_wf_datetime(raw: str) -> datetime:
    """
    Parse a WhoisFreaks timestamp into a timezone-aware UTC datetime.

    The API returns dates like "2026-09-1 07:47:19 UTC" - note the day is NOT
    zero-padded. strptime's %d handles that, but we try a few shapes anyway
    because a silent parse failure here would break every days-remaining number
    in the report.
    """
    if not raw or not isinstance(raw, str):
        raise ValueError(f"empty or non-string date: {raw!r}")

    s = raw.strip()
    for suffix in (" UTC", "UTC", " GMT", "Z"):
        if s.endswith(suffix):
            s = s[: -len(suffix)].strip()
            break

    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%b %d %H:%M:%S %Y",  # stdlib getpeercert() shape, just in case
    )
    for fmt in formats:
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    raise ValueError(f"unrecognised date format: {raw!r}")


def days_until(dt: datetime, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    return (dt - now).days


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class CertInfo:
    chain_order: str
    common_name: str
    issuer: str
    not_before: datetime | None
    not_after: datetime | None
    days_left: int | None
    serial: str
    sig_algorithm: str
    key: str
    sans: list[str] = field(default_factory=list)


@dataclass
class DomainResult:
    domain: str
    status: str
    certs: list[CertInfo] = field(default_factory=list)
    error: str | None = None
    raw: Any = None

    @property
    def leaf(self) -> CertInfo | None:
        for c in self.certs:
            if c.chain_order == "end-user":
                return c
        return self.certs[0] if self.certs else None

    @property
    def min_days(self) -> int | None:
        vals = [c.days_left for c in self.certs if c.days_left is not None]
        return min(vals) if vals else None

    @property
    def weakest(self) -> CertInfo | None:
        """The cert in the chain that expires first - what we actually alert on."""
        scored = [c for c in self.certs if c.days_left is not None]
        return min(scored, key=lambda c: c.days_left) if scored else None

    @property
    def flags(self) -> list[str]:
        """
        Trust problems that a pure expiry check would miss.

        A self-signed cert can have years left and still break every browser,
        so a healthy expiry date is not the same as a healthy certificate.
        """
        notes: list[str] = []
        leaf = self.leaf
        if not leaf:
            return notes

        if leaf.issuer and leaf.common_name and leaf.issuer == leaf.common_name:
            notes.append("self-signed")
        elif len(self.certs) == 1 and leaf.chain_order in ("end-user", "unknown"):
            # No intermediate came back. Either the server serves an incomplete
            # chain, or chain=true didn't take.
            notes.append("no-chain")
        return notes


# --------------------------------------------------------------------------
# API client
# --------------------------------------------------------------------------

def build_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=3,
        connect=3,
        read=3,
        backoff_factor=1.5,           # 0s, 1.5s, 3s, 6s
        status_forcelist=(500, 502, 503, 504),
        allowed_methods=frozenset(["GET"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_maxsize=20)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": "ssl-monitor/1.0 (+github.com/WhoisFreaks/wf-ssl-monitor)"})
    return session


def extract_cert(node: dict) -> CertInfo:
    subject = node.get("subject") or {}
    issuer = node.get("issuer") or {}
    pubkey = node.get("publicKey") or {}
    extensions = node.get("extensions") or {}
    san_block = extensions.get("subjectAlternativeNames") or {}

    not_before = not_after = None
    for src, key in ((node.get("validityStartDate"), "start"),
                     (node.get("validityEndDate"), "end")):
        if not src:
            continue
        try:
            parsed = parse_wf_datetime(src)
        except ValueError:
            parsed = None
        if key == "start":
            not_before = parsed
        else:
            not_after = parsed

    key_desc = " ".join(
        str(p) for p in (pubkey.get("keyAlgorithm"), pubkey.get("keySize")) if p
    )

    return CertInfo(
        chain_order=node.get("chainOrder") or "unknown",
        common_name=subject.get("commonName") or "-",
        issuer=issuer.get("commonName") or issuer.get("organization") or "-",
        not_before=not_before,
        not_after=not_after,
        days_left=days_until(not_after) if not_after else None,
        serial=node.get("serialNumber") or "-",
        sig_algorithm=node.get("signatureAlgorithm") or "-",
        key=key_desc or "-",
        sans=list(san_block.get("dnsNames") or []),
    )


def find_cert_entries(payload: Any) -> list[dict]:
    """
    Pull out the objects that carry a sslCertificates list.

    The docs show a top-level array, but the live API returns a single object,
    so don't trust either shape. This accepts: a bare array, a single object, a
    payload wrapping the data under a key, or a lone certificate with the
    validity fields sitting at the top level (which is what chain=false gives).
    """
    if isinstance(payload, list):
        out = []
        for item in payload:
            if isinstance(item, dict):
                out.extend(find_cert_entries(item))
        return out

    if not isinstance(payload, dict):
        return []

    if payload.get("sslCertificates"):
        certs = payload["sslCertificates"]
        if isinstance(certs, dict):          # single cert, not wrapped in a list
            payload = {**payload, "sslCertificates": [certs]}
        return [payload]

    # Data nested one level down under some envelope key.
    for key in ("data", "result", "results", "response", "ssl", "sslData",
                "sslCertificate", "certificates"):
        nested = payload.get(key)
        if isinstance(nested, (dict, list)):
            found = find_cert_entries(nested)
            if found:
                return found

    # A single flat certificate object with no wrapper at all.
    if payload.get("validityEndDate") or payload.get("subject"):
        return [{"domainName": payload.get("domainName"), "sslCertificates": [payload]}]

    return []


def response_error(payload: Any) -> str | None:
    """Detect an error carried inside a 200 response body."""
    if not isinstance(payload, dict):
        return None
    if payload.get("status") is False or payload.get("success") is False:
        for key in ("message", "error_message", "error"):
            value = payload.get(key)
            if isinstance(value, dict):
                value = value.get("message")
            if isinstance(value, str) and value.strip():
                return value.split("[For Technical Support")[0].strip()
        return "API reported failure with no message"
    return None


def error_message(resp: requests.Response) -> str:
    """Pull the human-readable message out of a WhoisFreaks error response."""
    try:
        body = resp.json()
    except ValueError:
        return resp.text.strip()[:160] or f"HTTP {resp.status_code}"

    if isinstance(body, dict):
        for key in ("message", "error_message", "error"):
            value = body.get(key)
            if isinstance(value, dict):
                value = value.get("message")
            if isinstance(value, str) and value.strip():
                # Strip the support-email boilerplate; it's noise in a table.
                return value.split("[For Technical Support")[0].strip()
    return f"HTTP {resp.status_code}"


def classify(result: DomainResult, warn: int, crit: int) -> str:
    if result.error:
        return STATUS_ERROR
    days = result.min_days
    if days is None:
        return STATUS_ERROR
    if days < 0:
        return STATUS_EXPIRED
    if days <= crit:
        return STATUS_CRIT
    if days <= warn:
        return STATUS_WARN
    return STATUS_OK


def check_domain(
        domain: str,
        api_key: str,
        session: requests.Session,
        limiter: RateLimiter,
        warn: int,
        crit: int,
        timeout: int,
        keep_raw: bool = False,
) -> DomainResult:
    params = {"apiKey": api_key, "domainName": domain, "chain": "true"}
    keep_raw = True  # always retain on failure; see find_cert_entries

    for attempt in range(3):
        limiter.acquire()
        try:
            resp = session.get(API_URL, params=params, timeout=timeout)
        except requests.RequestException as exc:
            return DomainResult(domain, STATUS_ERROR, error=f"request failed: {exc}")

        # 429: the API tells us exactly how long to wait, in nanoseconds.
        if resp.status_code == 429:
            raw_wait = resp.headers.get("x-ratelimit-remaining-time")
            try:
                pause = min(int(raw_wait) / 1_000_000_000, 90)
            except (TypeError, ValueError):
                pause = 15.0
            if attempt < 2:
                time.sleep(max(pause, 1.0))
                continue
            return DomainResult(domain, STATUS_ERROR, error="rate limited (429)")

        break

    if resp.status_code != 200:
        # Errors look like:
        # {"timestamp":"...","path":"/v1.0/ssl/live","status":401,
        #  "error":"Api Access Exception","message":"Provided API key is invalid. ..."}
        return DomainResult(
            domain, STATUS_ERROR,
            error=f"HTTP {resp.status_code}: {error_message(resp)}",
        )

    try:
        payload = resp.json()
    except ValueError:
        return DomainResult(domain, STATUS_ERROR, error="response was not JSON")

    inline_error = response_error(payload)
    if inline_error:
        return DomainResult(domain, STATUS_ERROR, error=inline_error,
                            raw=payload)

    entries = find_cert_entries(payload)
    if not entries:
        # Don't fail silently — say what actually came back so it's fixable.
        if isinstance(payload, dict):
            shape = f"object with keys: {', '.join(sorted(payload)[:8]) or 'none'}"
        elif isinstance(payload, list):
            shape = f"array of {len(payload)} item(s)"
        else:
            shape = type(payload).__name__
        return DomainResult(domain, STATUS_ERROR,
                            error=f"no certificate data found ({shape})",
                            raw=payload)

    nodes = [n for n in entries[0].get("sslCertificates", []) if isinstance(n, dict)]
    if not nodes:
        return DomainResult(domain, STATUS_ERROR, error="no SSL certificate served",
                            raw=payload)

    certs = [extract_cert(n) for n in nodes]
    if not any(c.not_after for c in certs):
        return DomainResult(domain, STATUS_ERROR,
                            error="found certs but no parseable expiry date",
                            raw=payload)

    result = DomainResult(domain, STATUS_OK, certs=certs,
                          raw=payload if keep_raw else None)
    result.status = classify(result, warn, crit)
    return result


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

COLOURS = {
    STATUS_OK: "\033[32m",
    STATUS_WARN: "\033[33m",
    STATUS_CRIT: "\033[31m",
    STATUS_EXPIRED: "\033[35m",
    STATUS_ERROR: "\033[90m",
}
RESET = "\033[0m"


def colourise(text: str, status: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{COLOURS.get(status, '')}{text}{RESET}"


def print_table(results: list[DomainResult], colour: bool) -> None:
    rows = []
    for r in results:
        weakest = r.weakest
        if r.error:
            rows.append((r.domain, "-", "-", (r.error or "")[:38], STATUS_ERROR))
        else:
            expires = weakest.not_after.strftime("%Y-%m-%d") if weakest and weakest.not_after else "-"
            days = str(weakest.days_left) if weakest and weakest.days_left is not None else "-"
            status = r.status
            if r.flags:
                status = f"{status} ({', '.join(r.flags)})"
            rows.append((r.domain, days, expires, (weakest.issuer if weakest else "-")[:38], status))

    headers = ("DOMAIN", "DAYS", "EXPIRES", "ISSUER", "STATUS")
    widths = [
        max(len(headers[i]), max((len(row[i]) for row in rows), default=0))
        for i in range(5)
    ]

    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("-" * len(line))
    for row in rows:
        cells = [
            row[0].ljust(widths[0]),
            row[1].rjust(widths[1]),
            row[2].ljust(widths[2]),
            row[3].ljust(widths[3]),
            row[4].ljust(widths[4]),
        ]
        base_status = row[4].split(" (")[0]
        print(colourise("  ".join(cells), base_status, colour))


def print_chain(result: DomainResult) -> None:
    print(f"\n{result.domain}")
    if result.error:
        print(f"  error: {result.error}")
        return
    for cert in result.certs:
        days = "?" if cert.days_left is None else f"{cert.days_left}d"
        print(f"  [{cert.chain_order}] {cert.common_name}")
        print(f"      issuer  : {cert.issuer}")
        print(f"      expires : {cert.not_after} ({days} left)")
        print(f"      key/sig : {cert.key} / {cert.sig_algorithm}")
        if cert.sans:
            shown = ", ".join(cert.sans[:6])
            more = f" (+{len(cert.sans) - 6} more)" if len(cert.sans) > 6 else ""
            print(f"      SANs    : {shown}{more}")


def write_json(path: str, results: list[DomainResult]) -> None:
    payload = []
    for r in results:
        weakest = r.weakest
        payload.append({
            "domain": r.domain,
            "status": r.status,
            "error": r.error,
            "days_left": weakest.days_left if weakest else None,
            "expires": weakest.not_after.isoformat() if weakest and weakest.not_after else None,
            "issuer": weakest.issuer if weakest else None,
            "flags": r.flags,
            "chain": [
                {
                    "chainOrder": c.chain_order,
                    "commonName": c.common_name,
                    "issuer": c.issuer,
                    "notAfter": c.not_after.isoformat() if c.not_after else None,
                    "daysLeft": c.days_left,
                    "signatureAlgorithm": c.sig_algorithm,
                    "key": c.key,
                    "sans": c.sans,
                }
                for c in r.certs
            ],
        })
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def write_csv(path: str, results: list[DomainResult]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["domain", "status", "days_left", "expires", "issuer", "flags", "error"])
        for r in results:
            w = r.weakest
            writer.writerow([
                r.domain,
                r.status,
                w.days_left if w else "",
                w.not_after.strftime("%Y-%m-%d") if w and w.not_after else "",
                w.issuer if w else "",
                ";".join(r.flags),
                r.error or "",
                ])


def send_slack(webhook: str, results: list[DomainResult], warn: int, crit: int) -> bool:
    flagged = [r for r in results if r.status in (STATUS_WARN, STATUS_CRIT, STATUS_EXPIRED, STATUS_ERROR)]
    if not flagged:
        return False

    lines = []
    for r in sorted(flagged, key=lambda x: (x.min_days if x.min_days is not None else -999)):
        if r.error:
            lines.append(f":grey_question: *{r.domain}* - lookup failed: {r.error}")
            continue
        w = r.weakest
        icon = {STATUS_EXPIRED: ":skull:", STATUS_CRIT: ":rotating_light:", STATUS_WARN: ":warning:"}[r.status]
        where = "" if w.chain_order == "end-user" else f" ({w.chain_order} cert)"
        lines.append(
            f"{icon} *{r.domain}*{where} expires in *{w.days_left} days* "
            f"({w.not_after:%Y-%m-%d}, {w.issuer})"
        )

    text = "*TLS certificate check*\n" + "\n".join(lines)
    resp = requests.post(webhook, json={"text": text}, timeout=10)
    resp.raise_for_status()
    return True


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def load_domains(args_targets: list[str]) -> list[str]:
    domains: list[str] = []
    for target in args_targets:
        if os.path.isfile(target):
            with open(target, encoding="utf-8") as fh:
                for raw in fh:
                    item = raw.strip()
                    if item and not item.startswith("#"):
                        domains.append(item)
        else:
            domains.append(target)

    seen, unique = set(), []
    for d in domains:
        key = d.lower()
        if key not in seen:
            seen.add(key)
            unique.append(d)
    return unique


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Monitor TLS certificate expiry via the WhoisFreaks SSL API."
    )
    parser.add_argument("targets", nargs="+",
                        help="domain names, or a path to a file with one domain per line")
    parser.add_argument("--warn", type=int, default=30, help="warn at N days left (default 30)")
    parser.add_argument("--crit", type=int, default=7, help="critical at N days left (default 7)")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS,
                        help=f"concurrent lookups (default {DEFAULT_WORKERS})")
    parser.add_argument("--rpm", type=int, default=DEFAULT_RPM,
                        help=f"requests per minute cap (default {DEFAULT_RPM}, the free-tier limit)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="per-request timeout")
    parser.add_argument("--verbose", action="store_true", help="print the full certificate chain")
    parser.add_argument("--json", dest="json_out", metavar="PATH", help="write results as JSON")
    parser.add_argument("--csv", dest="csv_out", metavar="PATH", help="write results as CSV")
    parser.add_argument("--slack", action="store_true",
                        help="post flagged domains to SLACK_WEBHOOK_URL")
    parser.add_argument("--no-colour", action="store_true", help="disable coloured output")
    parser.add_argument("--debug", action="store_true", help="dump raw API payloads")
    args = parser.parse_args()

    api_key = os.environ.get("WHOISFREAKS_API_KEY")
    if not api_key:
        print("error: set WHOISFREAKS_API_KEY (get a key at "
              "https://billing.whoisfreaks.com/signup)", file=sys.stderr)
        return 3

    domains = load_domains(args.targets)
    if not domains:
        print("error: no domains to check", file=sys.stderr)
        return 3

    if args.crit > args.warn:
        print("error: --crit must be <= --warn", file=sys.stderr)
        return 3

    session = build_session()
    limiter = RateLimiter(args.rpm)
    workers = max(1, min(args.workers, len(domains)))

    started = time.monotonic()
    results: list[DomainResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(check_domain, d, api_key, session, limiter,
                        args.warn, args.crit, args.timeout, args.debug): d
            for d in domains
        }
        for future in as_completed(futures):
            try:
                results.append(future.result())
            except Exception as exc:  # noqa: BLE001 - never let one domain kill the run
                results.append(DomainResult(futures[future], STATUS_ERROR, error=str(exc)))

    order = {d.lower(): i for i, d in enumerate(domains)}
    results.sort(key=lambda r: order.get(r.domain.lower(), 0))
    elapsed = time.monotonic() - started

    print_table(results, colour=not args.no_colour and sys.stdout.isatty())

    if args.verbose:
        for r in results:
            print_chain(r)

    # Any result that kept a raw payload failed to parse — show it unprompted,
    # because "rerun with a flag" is a waste of a scheduled run.
    unparsed = [r for r in results if r.raw is not None and r.status == STATUS_ERROR]
    if unparsed and not args.debug:
        print("\n" + "=" * 70)
        print("Could not parse these responses. Raw payload below:")
        print("=" * 70)
        for r in unparsed[:3]:
            print(f"\n--- {r.domain} ---")
            print(json.dumps(r.raw, indent=2)[:3000])

    if args.debug:
        for r in results:
            if r.raw is not None:
                print(f"\n--- raw payload: {r.domain} ---")
                print(json.dumps(r.raw, indent=2)[:4000])

    counts = {s: sum(1 for r in results if r.status == s)
              for s in (STATUS_OK, STATUS_WARN, STATUS_CRIT, STATUS_EXPIRED, STATUS_ERROR)}
    print(
        f"\n{len(results)} domains in {elapsed:.1f}s - "
        f"{counts[STATUS_OK]} ok, {counts[STATUS_WARN]} warning, "
        f"{counts[STATUS_CRIT]} critical, {counts[STATUS_EXPIRED]} expired, "
        f"{counts[STATUS_ERROR]} errors"
    )

    if args.json_out:
        write_json(args.json_out, results)
        print(f"wrote {args.json_out}")
    if args.csv_out:
        write_csv(args.csv_out, results)
        print(f"wrote {args.csv_out}")

    if args.slack:
        webhook = os.environ.get("SLACK_WEBHOOK_URL")
        if not webhook:
            print("warning: --slack given but SLACK_WEBHOOK_URL is unset", file=sys.stderr)
        else:
            try:
                sent = send_slack(webhook, results, args.warn, args.crit)
                print("slack: alert sent" if sent else "slack: nothing to report")
            except requests.RequestException as exc:
                print(f"warning: slack post failed: {exc}", file=sys.stderr)

    if counts[STATUS_CRIT] or counts[STATUS_EXPIRED]:
        return 2
    if counts[STATUS_WARN]:
        return 1
    if counts[STATUS_ERROR]:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())