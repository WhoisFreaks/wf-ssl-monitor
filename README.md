# wf-ssl-monitor

Check TLS certificate expiry across a list of domains and get alerted before anything breaks. Uses the [WhoisFreaks SSL Certificate API](https://whoisfreaks.com/documentation/ssl-certificate-api).

Checks the **full certificate chain**, not just the leaf, so an expiring intermediate doesn't slip past you.

## Setup

```bash
git clone https://github.com/WhoisFreaks/wf-ssl-monitor.git
cd wf-ssl-monitor
pip install -r requirements.txt
export WHOISFREAKS_API_KEY="your_key"   # 500 free credits at billing.whoisfreaks.com/signup
```

## Usage

```bash
# a few domains
python ssl_monitor.py example.com github.com

# from a file, with custom thresholds
python ssl_monitor.py domains.txt --warn 30 --crit 7

# full chain detail
python ssl_monitor.py whoisfreaks.com --verbose

# alerting + reports
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
python ssl_monitor.py domains.txt --slack --json report.json --csv report.csv
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | all certificates healthy |
| 1 | at least one warning |
| 2 | at least one critical or expired |
| 3 | at least one lookup failed |

Nagios-style, so cron and CI can act on the result.

## Rate limits

The free tier allows 10 requests/minute on live endpoints. The script paces itself with `--rpm` (default 10) and backs off on HTTP 429 using the API's own `x-ratelimit-remaining-time` header. On a paid plan, raise it:

```bash
python ssl_monitor.py domains.txt --rpm 60 --workers 8
```

## Scheduled runs

`.github/workflows/ssl-check.yml` runs the check daily at 08:00 UTC. Add `WHOISFREAKS_API_KEY` and `SLACK_WEBHOOK_URL` under **Settings → Secrets and variables → Actions**.

For cron:

```
0 8 * * * cd /opt/wf-ssl-monitor && /usr/bin/python3 ssl_monitor.py domains.txt --slack
```

## The zero-dependency version

`check_expiry_stdlib.py` does the same job with only `ssl` and `socket`. It's genuinely useful for a handful of directly reachable hosts. It also breaks in instructive ways — self-signed certs, TLS-intercepting proxies, invisible intermediates:

```bash
python check_expiry_stdlib.py github.com expired.badssl.com self-signed.badssl.com
```

## Domain lists

`domains.txt` holds hosts that should be healthy. This is what the scheduled job reads, so anything failing there is a real alert.

`domains.test.txt` holds deliberately broken hosts. Never schedule against it; `expired.badssl.com` lapsed in 2015 and will always exit non-zero. Run it by hand to confirm the checker still works:

```bash
python ssl_monitor.py domains.test.txt
```

If `expired.badssl.com` comes back OK, something between you and the internet is intercepting TLS and re-signing certificates.

## License

MIT — see [LICENSE](LICENSE).