#!/usr/bin/env python3
"""Daily NextDNS browsing timeline, emailed to you.

Pulls the last 24 hours of DNS logs from the NextDNS API and turns them into a
per-device timeline of site activity, e.g.
    3:10 PM - 3:45 PM  youtube.com  (212 lookups)
Note: DNS only shows domains, not exact pages or URLs.

Required environment variables:
  NEXTDNS_API_KEY     your key from my.nextdns.io -> Account
  NEXTDNS_PROFILE_ID  the 6-character configuration ID (Setup tab)
  SMTP_USER           the email address you send from (e.g. your Gmail)
  SMTP_PASS           an app password (NOT your normal password)
Optional:
  MAIL_TO             where to send the report (default: SMTP_USER)
  SMTP_HOST           default smtp.gmail.com
  REPORT_TZ           time zone for the report (default America/Denver)
  SESSION_GAP_MIN     minutes of silence that end a "visit" (default 5)
  MIN_QUERIES         hide visits with fewer lookups than this (default 2)
  MAX_LINES           max timeline lines per device (default 150)
"""
import json
import os
import smtplib
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from email.message import EmailMessage
from zoneinfo import ZoneInfo

API_KEY = os.environ["NEXTDNS_API_KEY"]
PROFILE = os.environ["NEXTDNS_PROFILE_ID"]
SMTP_USER = os.environ["SMTP_USER"]
SMTP_PASS = os.environ["SMTP_PASS"]
MAIL_TO = os.environ.get("MAIL_TO", SMTP_USER)
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
TZ = ZoneInfo(os.environ.get("REPORT_TZ", "America/Denver"))
GAP = timedelta(minutes=int(os.environ.get("SESSION_GAP_MIN", "5")))
MIN_QUERIES = int(os.environ.get("MIN_QUERIES", "2"))
MAX_LINES = int(os.environ.get("MAX_LINES", "150"))

# Background / infrastructure domains that clutter the report.
# Edit freely. Anything matched here is counted but not listed.
NOISE_SUFFIXES = (
    "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net",
    "gstatic.com", "googleapis.com", "googleusercontent.com",
    "gvt1.com", "gvt2.com", "doubleclick.net", "google-analytics.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "msftconnecttest.com",
    "akamaiedge.net", "akamai.net", "cloudfront.net", "fastly.net",
    "cloudflare.com", "amazonaws.com", "nextdns.io", "ntp.org",
)


def fetch_logs():
    rows, cursor = [], None
    for _ in range(50):  # safety cap: 50 pages x 1000 rows
        params = {"from": "-24h", "limit": "1000"}
        if cursor:
            params["cursor"] = cursor
        url = (
            f"https://api.nextdns.io/profiles/{PROFILE}/logs?"
            + urllib.parse.urlencode(params)
        )
        req = urllib.request.Request(url, headers={"X-Api-Key": API_KEY})
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.load(resp)
        rows.extend(body.get("data", []))
        cursor = ((body.get("meta") or {}).get("pagination") or {}).get("cursor")
        if not cursor:
            break
    return rows


def is_noise(domain):
    return domain.endswith(NOISE_SUFFIXES)


def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(TZ)


def clock(dt):
    return dt.strftime("%I:%M %p").lstrip("0")


def make_visits(events):
    """events: list of (datetime, site). Returns sorted (start, end, site, count)."""
    by_site = defaultdict(list)
    for dt, site in events:
        by_site[site].append(dt)
    visits = []
    for site, times in by_site.items():
        times.sort()
        start = prev = times[0]
        n = 1
        for t in times[1:]:
            if t - prev > GAP:
                visits.append((start, prev, site, n))
                start, n = t, 0
            prev = t
            n += 1
        visits.append((start, prev, site, n))
    return sorted(visits)


def build_report(rows):
    events = defaultdict(list)       # device -> [(time, site)]
    blocked = defaultdict(Counter)   # device -> site -> count
    noise_count = Counter()          # device -> hidden background queries

    for r in rows:
        device = (r.get("device") or {}).get("name") or r.get("clientIp") or "Unknown device"
        site = r.get("root") or r.get("domain") or "?"
        if r.get("status") == "blocked":
            blocked[device][site] += 1
        elif is_noise(site):
            noise_count[device] += 1
        else:
            try:
                events[device].append((parse_ts(r["timestamp"]), site))
            except (KeyError, ValueError):
                pass

    lines = [f"Browsing timeline, last 24 hours ({len(rows)} total lookups)",
             f"Times are {TZ.key}. Domains only: DNS can't show exact pages.", ""]
    devices = sorted(set(events) | set(blocked) | set(noise_count))
    if not devices:
        lines.append("No activity found. If that seems wrong, check that logging is on in NextDNS.")

    for device in devices:
        lines.append(f"=== {device} ===")
        visits = make_visits(events[device])
        shown = [v for v in visits if v[3] >= MIN_QUERIES]
        hidden_short = len(visits) - len(shown)
        if shown:
            last_date = None
            for i, (start, end, site, n) in enumerate(shown):
                if i >= MAX_LINES:
                    lines.append(f"  ...and {len(shown) - MAX_LINES} more visits")
                    break
                if start.date() != last_date:
                    last_date = start.date()
                    lines.append(f"-- {start:%a %b} {start.day} --")
                span = clock(start) if start == end or clock(start) == clock(end) \
                    else f"{clock(start)} - {clock(end)}"
                lines.append(f"  {span}  {site}  ({n} lookups)")
        else:
            lines.append("No site visits beyond background traffic.")
        if blocked[device]:
            lines.append("Blocked attempts:")
            lines += [f"  {site}  ({n})" for site, n in blocked[device].most_common(15)]
        lines.append(f"(Hidden: {noise_count[device]} background lookups, "
                     f"{hidden_short} very short visits)")
        lines.append("")
    return "\n".join(lines)


def send_email(text):
    msg = EmailMessage()
    msg["Subject"] = f"Daily browsing timeline {datetime.now(TZ):%Y-%m-%d}"
    msg["From"] = SMTP_USER
    msg["To"] = MAIL_TO
    msg.set_content(text)
    with smtplib.SMTP_SSL(SMTP_HOST, 465, timeout=30) as smtp:
        smtp.login(SMTP_USER, SMTP_PASS)
        smtp.send_message(msg)


if __name__ == "__main__":
    report = build_report(fetch_logs())
    print(report)
    send_email(report)
