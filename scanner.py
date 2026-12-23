#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Launch Leak Check — passive public-surface scanner (v1.0)
=========================================================

What it does
------------
A small, SAFE, read-only checker for sites built with AI app builders
(Lovable, Bolt, v0, Cursor, Replit, Base44 …). It only looks at what a
browser already receives when it opens the home page:

  1. Public HTTP response headers of the page
       - Strict-Transport-Security (HSTS)
       - Content-Security-Policy (CSP)
       - X-Content-Type-Options
       - X-Frame-Options
       - CORS wildcard (Access-Control-Allow-Origin: *)
       - plus a few informational headers (Referrer-Policy, X-Powered-By …)
  2. Publicly served <script> bundles referenced by that page
       - obvious accidental secret prefixes (sk_live_, AIza, sk-, ghp_,
         AKIA, xox?- , private-key blocks …)
       - JWTs: decoded only to read the `role` claim, to tell a Supabase
         `anon` key (normal, public by design) from a `service_role` key
         (critical leak)

What it NEVER does (safety contract)
------------------------------------
  * No database queries, no REST/RPC calls, no Supabase endpoint probing.
  * No login, no signup, no auth bypass, no fuzzing, no form submissions.
  * No port scanning, no directory brute-forcing, no subdomain enumeration.
  * No requests to third-party hosts — only the target page and script
    files served from the same host.
  * Private / loopback / link-local / reserved addresses are refused.
  * Secret values are masked in output (prefix + length only).
  * Nothing is stored on disk unless you pass --json (summary only, masked).

It is NOT a legal opinion or a formal penetration test. A passive scan
cannot tell whether Supabase Row Level Security (RLS) is actually on.
That check requires verified ownership and is part of the paid audit.

Usage
-----
  python3 scanner.py https://example.com
  python3 scanner.py example.com --json out.json
  python3 scanner.py https://example.com --no-color
  python3 scanner.py --self-test

Exit codes: 0 = scan completed (whatever it found), 1 = network error,
            2 = refused target (bad URL / non-public address).
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

SCANNER_VERSION = "1.0"
USER_AGENT = "LaunchLeakCheck-PassiveScanner/1.0 (passive header & client-bundle check; no DB queries)"
KST = dt.timezone(dt.timedelta(hours=9))

MAX_HTML_BYTES = 1_500_000
MAX_SCRIPT_BYTES = 1_200_000
MAX_SCRIPTS = 8
REQUEST_DELAY_S = 0.25
MAX_REDIRECTS = 3

DISCLAIMER = (
    "Not a legal opinion or formal penetration test. Non-destructive passive check of "
    "publicly served headers & configuration only. Ownership verification required before "
    "any active Supabase/RLS check."
)

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}
SEV_PENALTY = {"critical": 30, "high": 15, "medium": 8, "low": 3, "info": 0}


# --------------------------------------------------------------------------
# Safety: only public addresses
# --------------------------------------------------------------------------
def check_public_host(host: str):
    """Resolve host and refuse anything that is not a public internet address."""
    if not host:
        return False, "empty host", []
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        return False, f"DNS lookup failed: {e}", []
    ips = []
    for info in infos:
        addr = info[4][0]
        if addr in ips:
            continue
        ips.append(addr)
    if not ips:
        return False, "host resolved to no addresses", []
    for addr in ips:
        try:
            ip = ipaddress.ip_address(addr.split("%")[0])
        except ValueError:
            return False, f"unparseable address {addr}", ips
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return False, f"address {addr} is not a public internet address", ips
    return True, "ok", ips


# --------------------------------------------------------------------------
# Fetch (GET only, size-capped, redirect-capped)
# --------------------------------------------------------------------------
class _LimitedRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS


def fetch(url: str, timeout: float, max_bytes: int, accept: str):
    """One passive GET. Returns dict(status, final_url, headers, body, error)."""
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": accept,
            "Accept-Language": "en-US,en;q=0.8",
            "Accept-Encoding": "identity",
            "Connection": "close",
        },
    )
    opener = urllib.request.build_opener(_LimitedRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            hdrs = {}
            for k, v in resp.headers.items():
                hdrs.setdefault(k.lower(), []).append(v)
            body = resp.read(max_bytes + 1)
            truncated = len(body) > max_bytes
            if truncated:
                body = body[:max_bytes]
            return {
                "status": getattr(resp, "status", None) or resp.getcode(),
                "final_url": resp.geturl(),
                "headers": hdrs,
                "body": body,
                "truncated": truncated,
                "error": None,
            }
    except urllib.error.HTTPError as e:
        hdrs = {}
        try:
            for k, v in e.headers.items():
                hdrs.setdefault(k.lower(), []).append(v)
        except Exception:
            pass
        return {"status": e.code, "final_url": url, "headers": hdrs, "body": b"",
                "truncated": False, "error": f"HTTP {e.code}"}
    except Exception as e:  # noqa: BLE001 — network errors are reported, not raised
        return {"status": None, "final_url": url, "headers": {}, "body": b"",
                "truncated": False, "error": str(e)[:200]}


# --------------------------------------------------------------------------
# HTML parsing (scripts only)
# --------------------------------------------------------------------------
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts = []       # same-origin script src candidates (as written)
        self.inline_scripts = []  # [(index, text)]
        self._in_script = False
        self._buf = []
        self._idx = 0

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            a = dict(attrs)
            src = a.get("src")
            if src:
                self.scripts.append(src)
            else:
                self._in_script = True
                self._buf = []

    def handle_data(self, data):
        if self._in_script:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self.inline_scripts.append((self._idx, "".join(self._buf)))
            self._idx += 1
            self._in_script = False
            self._buf = []


# --------------------------------------------------------------------------
# Secret / config patterns (all read-only regexes over public text)
# --------------------------------------------------------------------------
RULES = [
    dict(id="private_key", sev="critical", title="Private key block in public content",
         rx=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
         fix="Revoke the key pair, issue a new one, keep the private key server-side only."),
    dict(id="jwt", sev="info", title="JWT found in public content",  # severity refined after decode
         rx=re.compile(r"eyJ[A-Za-z0-9_=-]{8,}\.eyJ[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_=-]{5,}"),
         fix=""),
    dict(id="stripe_live", sev="critical", title="Stripe live secret key pattern in public bundle",
         rx=re.compile(r"(?:sk|rk)_live_[0-9A-Za-z]{16,}"),
         fix="Roll the key in Stripe Dashboard → Developers → API keys, then call secrets from a server route only."),
    dict(id="stripe_test", sev="info", title="Stripe test key pattern in public bundle",
         rx=re.compile(r"sk_test_[0-9A-Za-z]{16,}"),
         fix="Test keys are not live money, but keep even test keys server-side to build the right habit."),
    dict(id="anthropic", sev="critical", title="Anthropic API key pattern in public bundle",
         rx=re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
         fix="Revoke in the console, create a new key, move calls to an edge function / server route."),
    dict(id="openai", sev="critical", title="OpenAI-style API key pattern in public bundle",
         rx=re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"),
         fix="Revoke in the dashboard, create a new key, move calls to an edge function / server route."),
    dict(id="google_api", sev="high", title="Google API key pattern in public bundle",
         rx=re.compile(r"AIza[0-9A-Za-z_-]{35}"),
         fix="Restrict the key by HTTP referrer and API in Google Cloud Console, or proxy the call server-side."),
    dict(id="github", sev="critical", title="GitHub token pattern in public bundle",
         rx=re.compile(r"(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{36})"),
         fix="Revoke the token on GitHub → Settings → Developer settings, then rotate."),
    dict(id="aws", sev="critical", title="AWS access key ID pattern in public bundle",
         rx=re.compile(r"AKIA[0-9A-Z]{16}"),
         fix="Deactivate the access key in AWS IAM and issue a scoped replacement."),
    dict(id="slack", sev="high", title="Slack token pattern in public bundle",
         rx=re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
         fix="Revoke the token in the Slack app settings and rotate."),
    dict(id="sendgrid", sev="critical", title="SendGrid API key pattern in public bundle",
         rx=re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
         fix="Delete the key in SendGrid → Settings → API Keys and create a server-only replacement."),
    dict(id="sourcemap", sev="low", title="Source map reference in public JS bundle",
         rx=re.compile(r"//[#@]\s*sourceMappingURL=[^\s\"']+"),
         fix="Disable production source maps, or make sure the .map file does not expose server-side code."),
    dict(id="supabase_url", sev="info", title="Supabase project URL referenced in public content",
         rx=re.compile(r"https://([a-z0-9]{16,28})\.supabase\.co"),
         fix="Normal and expected. Confirm Row Level Security is enabled on every table after ownership verification."),
]


def _b64url_json(seg: str):
    pad = "=" * (-len(seg) % 4)
    try:
        raw = base64.urlsafe_b64decode(seg + pad)
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001
        return None


def mask_value(val: str) -> str:
    """Never echo a full secret: show a short prefix and the length only."""
    if len(val) <= 10:
        return f"{val[:2]}… [{len(val)} chars]"
    return f"{val[:8]}… [{len(val)} chars, value masked]"


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(text: str, where: str, findings: dict, stats: dict):
    """Run every pattern over one public text body; merge results by rule+mask."""
    spans = []  # accepted (start, end)
    for rule in RULES:
        for m in rule["rx"].finditer(text):
            s, e = m.span()
            if any(s < ae and as_ < e for as_, ae in spans):
                continue  # covered by a higher-priority rule
            spans.append((s, e))
            raw = m.group(0)
            sev = rule["sev"]
            title = rule["title"]
            detail = ""
            masked = mask_value(raw)
            if rule["id"] == "jwt":
                payload = _b64url_json(raw.split(".")[1])
                role = ""
                if isinstance(payload, dict):
                    role = str(payload.get("role") or payload.get("aud") or "")
                    iss = str(payload.get("iss") or "")
                    ref = str(payload.get("ref") or "")
                else:
                    iss = ref = ""
                if role == "service_role":
                    sev = "critical"
                    title = "Supabase service_role key in public bundle"
                    detail = ("Decoded JWT claim says role=service_role — this key bypasses Row Level Security. "
                              "Anyone who opens the page can read, write and delete every table.")
                    masked = f"{raw[:8]}…·role=service_role [{len(raw)} chars, value masked]"
                elif role == "anon":
                    sev = "info"
                    title = "Supabase anon key visible (published in the browser by design)"
                    detail = ("Supabase anon keys are meant to be public — what protects your data is Row Level "
                              "Security on every table. This scan cannot tell whether RLS is on. "
                              "Ownership verification is required before any active Supabase/RLS check.")
                    masked = f"{raw[:8]}…·role=anon [{len(raw)} chars, value masked]"
                elif payload is None:
                    sev = "low"
                    title = "JWT-shaped string in public content (undecodable)"
                    detail = "Looks like a token but the payload could not be decoded. Treat as exposed until reviewed."
                else:
                    sev = "medium"
                    title = f"JWT in public content (role/aud={role or 'unknown'})"
                    detail = (f"iss={iss or 'n/a'}; ref={ref or 'n/a'}. A token in client code may be a "
                              "Supabase anon key (normal) or a leaked privileged token — rotate if unsure.")
                fix = ("If role=service_role: reset the service_role key in Supabase → Settings → API, move the "
                       "call to an Edge Function, and never prefix server keys with VITE_/NEXT_PUBLIC_.")
            else:
                fix = rule["fix"]
                if rule["id"] == "supabase_url":
                    masked = raw
                    detail = (f"Project host: {m.group(1)}.supabase.co. Public project refs are normal; "
                              "the real question is whether RLS is enabled on every table.")
                if rule["id"] == "sourcemap":
                    masked = raw[:60] + ("…" if len(raw) > 60 else "")

            key = (rule["id"], masked, sev)
            f = findings.get(key)
            loc = {"where": where, "line": line_of(text, s)}
            if f is None:
                findings[key] = {
                    "rule": rule["id"], "severity": sev, "title": title, "detail": detail,
                    "locations": [loc], "sample": masked, "fix": fix,
                }
            else:
                if len(f["locations"]) < 4:
                    f["locations"].append(loc)
                f["count"] = f.get("count", 1) + 1
            stats["secret_hits"] += 1


# --------------------------------------------------------------------------
# Header checks
# --------------------------------------------------------------------------
def header_checks(headers: dict, url: str, findings: dict):
    def hv(name):
        v = headers.get(name.lower())
        return v[0] if v else None

    hsts = hv("strict-transport-security")
    if hsts is None:
        findings[("no_hsts", "", "medium")] = {
            "rule": "no_hsts", "severity": "medium", "title": "Strict-Transport-Security (HSTS) header missing",
            "detail": "Without HSTS the first visit can be downgraded to plain HTTP before redirecting.",
            "locations": [{"where": url, "line": 0}], "sample": "(no header)",
            "fix": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        }
    else:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts)
        age = int(m.group(1)) if m else 0
        if age < 15552000:
            findings[("hsts_short", "", "low")] = {
                "rule": "hsts_short", "severity": "low",
                "title": f"HSTS max-age is short ({age} s, under 180 days)",
                "detail": "Most scanners and browsers expect at least 15552000 seconds (180 days).",
                "locations": [{"where": url, "line": 0}], "sample": hsts[:80],
                "fix": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
            }

    csp = hv("content-security-policy")
    if csp is None:
        findings[("no_csp", "", "medium")] = {
            "rule": "no_csp", "severity": "medium", "title": "Content-Security-Policy (CSP) header missing",
            "detail": ("With no CSP, any injected script (XSS in a dependency, a copied snippet, a malicious "
                       "extension) runs with full access to your page and Supabase session."),
            "locations": [{"where": url, "line": 0}], "sample": "(no header)",
            "fix": ("Content-Security-Policy: default-src 'self'; script-src 'self'; "
                    "connect-src 'self' https://*.supabase.co; frame-ancestors 'none'; base-uri 'self'"),
        }
        csp_frame = False
    else:
        csp_frame = "frame-ancestors" in csp
        weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'", "*") if t in csp]
        if weak:
            findings[("csp_weak", "", "low")] = {
                "rule": "csp_weak", "severity": "low", "title": "CSP allows unsafe sources",
                "detail": f"CSP contains: {', '.join(weak)} — that weakens the protection it was added for.",
                "locations": [{"where": url, "line": 0}], "sample": csp[:120],
                "fix": "Replace 'unsafe-inline'/'unsafe-eval'/* with specific origins or nonces.",
            }

    xcto = hv("x-content-type-options")
    if xcto is None or xcto.strip().lower() != "nosniff":
        findings[("no_xcto", "", "low")] = {
            "rule": "no_xcto", "severity": "low", "title": "X-Content-Type-Options: nosniff missing",
            "detail": "Browsers may MIME-sniff uploaded or user-controlled files into runnable HTML/JS.",
            "locations": [{"where": url, "line": 0}], "sample": xcto or "(no header)",
            "fix": "X-Content-Type-Options: nosniff",
        }

    xfo = hv("x-frame-options")
    if xfo is None and not csp_frame:
        findings[("no_xfo", "", "low")] = {
            "rule": "no_xfo", "severity": "low", "title": "Clickjacking headers missing (X-Frame-Options / frame-ancestors)",
            "detail": "The page can be embedded in an invisible iframe and used for clickjacking.",
            "locations": [{"where": url, "line": 0}], "sample": "(no header)",
            "fix": "X-Frame-Options: DENY   (or CSP: frame-ancestors 'none')",
        }

    acao = hv("access-control-allow-origin")
    acac = (hv("access-control-allow-credentials") or "").lower()
    if acao == "*" and acac == "true":
        findings[("cors_cred", "", "medium")] = {
            "rule": "cors_cred", "severity": "medium",
            "title": "CORS wildcard combined with Access-Control-Allow-Credentials: true",
            "detail": "Any site could read authenticated responses in the user's browser.",
            "locations": [{"where": url, "line": 0}], "sample": f"ACAO: * · ACAC: true",
            "fix": "Reflect only an explicit allow-list of origins; never pair * with credentials.",
        }
    elif acao == "*":
        findings[("cors_wildcard", "", "info")] = {
            "rule": "cors_wildcard", "severity": "info",
            "title": "CORS wildcard (Access-Control-Allow-Origin: *) on this response",
            "detail": ("Fine on public static assets. It becomes a finding only if the same setting is used on "
                       "responses that contain private or authenticated data."),
            "locations": [{"where": url, "line": 0}], "sample": "Access-Control-Allow-Origin: *",
            "fix": "Keep wildcard for public static files only; scope private endpoints to your own origin.",
        }

    if hv("referrer-policy") is None:
        findings[("no_referrer", "", "info")] = {
            "rule": "no_referrer", "severity": "info", "title": "Referrer-Policy header not set",
            "detail": "Full URLs (including tokens in query strings) can leak to third parties via Referer.",
            "locations": [{"where": url, "line": 0}], "sample": "(no header)",
            "fix": "Referrer-Policy: strict-origin-when-cross-origin",
        }

    xpb = hv("x-powered-by")
    if xpb:
        findings[("xpb", "", "info")] = {
            "rule": "xpb", "severity": "info", "title": "X-Powered-By header discloses the stack",
            "detail": f"Response header: x-powered-by: {xpb[:60]}",
            "locations": [{"where": url, "line": 0}], "sample": xpb[:60],
            "fix": "Remove the X-Powered-By header in your server/framework settings.",
        }

    srv = hv("server") or ""
    if re.search(r"/v?\d+\.\d+", srv):
        findings[("server_ver", "", "info")] = {
            "rule": "server_ver", "severity": "info", "title": "Server header exposes version number",
            "detail": f"Response header: server: {srv[:60]}",
            "locations": [{"where": url, "line": 0}], "sample": srv[:60],
            "fix": "Enable server_tokens off (nginx) or hide the version in your host settings.",
        }


# --------------------------------------------------------------------------
# Scoring / report
# --------------------------------------------------------------------------
def score_findings(findings):
    score = 100
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f["severity"]] += 1
        score -= SEV_PENALTY[f["severity"]]
    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade, counts


COLORS = {
    "critical": "\033[1;91m", "high": "\033[91m", "medium": "\033[33m",
    "low": "\033[36m", "info": "\033[90m", "ok": "\033[32m", "dim": "\033[90m",
    "bold": "\033[1m", "reset": "\033[0m",
}


def colorize(sev, text, use_color):
    if not use_color:
        return text
    return f"{COLORS.get(sev, '')}{text}{COLORS['reset']}"


def render_report(result, use_color=True):
    out = []
    w = out.append
    tgt = result["target"]
    w(colorize("bold", "Launch Leak Check — passive public-surface scan", use_color))
    w(f"Target   : {tgt}  →  HTTP {result['status']}  ({result['final_url']})")
    w(f"Scanned  : {result['scanned_at']}  ·  scanner v{SCANNER_VERSION}  ·  passive GET only  ·  no DB queries  ·  nothing stored")
    w("")

    w(colorize("bold", "1) PUBLIC RESPONSE HEADERS", use_color))
    for h in result["header_rows"]:
        mark = "ok  " if h["state"] == "ok" else ("MISS" if h["state"] == "missing" else "note")
        tag = colorize("ok" if h["state"] == "ok" else ("medium" if h["state"] == "missing" else "info"), f"[{mark}]", use_color)
        val = h["value"] if h["value"] is not None else "—"
        w(f"  {tag} {h['name']:<28} {val}")
    w("")

    st = result["stats"]
    w(colorize("bold", "2) PUBLIC CLIENT BUNDLES", use_color))
    w(f"  HTML {st['html_bytes']:,} bytes · {st['scripts_ok']} script file(s) fetched "
      f"({st['script_bytes']:,} bytes) · {st['inline_scripts']} inline block(s) · "
      f"{st['scripts_skipped']} skipped · pattern hits: {st['secret_hits']}")
    for s in result["scripts"]:
        w(f"    - {s['url']}  [{s['status']}]  {s['bytes']:,} bytes")
    if not result["scripts"]:
        w("    (no same-origin <script src> files found)")
    w("")

    w(colorize("bold", f"3) FINDINGS  ({result['score']}/100 · grade {result['grade']})", use_color))
    if not result["findings"]:
        w(colorize("ok", "  No findings. (A passive scan only sees the public surface.)", use_color))
    for i, f in enumerate(result["findings"], 1):
        lab = colorize(f["severity"], f"[{SEV_LABEL[f['severity']]:<8}]", use_color)
        w(f"  {i:>2}. {lab} {f['title']}" + (f"  ×{f['count']}" if f.get("count", 1) > 1 else ""))
        if f.get("detail"):
            w(f"      {f['detail']}")
        for loc in f["locations"][:3]:
            ln = f":{loc['line']}" if loc.get("line") else ""
            w(f"      where: {loc['where']}{ln}")
        if f.get("sample"):
            w(f"      sample: {f['sample']}")
        if f.get("fix"):
            w(f"      fix   : {f['fix']}")
    w("")

    c = result["counts"]
    w(f"Counts: {c['critical']} critical · {c['high']} high · {c['medium']} medium · {c['low']} low · {c['info']} info")
    w(colorize("bold", "4) WHAT A PASSIVE SCAN CANNOT SEE (needs ownership verification)", use_color))
    w("  Supabase RLS & anon access · storage bucket rules · auth redirect allow-list · IDOR ·")
    w("  secrets in git history · dependency audit (npm audit) · server-side keys.")
    w("")
    w(colorize("dim", DISCLAIMER, use_color))
    return "\n".join(out)


# --------------------------------------------------------------------------
# Main scan
# --------------------------------------------------------------------------
def normalize_target(raw: str):
    raw = raw.strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    p = urlsplit(raw)
    if p.scheme not in ("http", "https"):
        return None
    if not p.hostname:
        return None
    return f"{p.scheme}://{p.netloc}{p.path or '/'}" + (f"?{p.query}" if p.query else "")


def run_scan(target: str, timeout: float = 12.0, max_scripts: int = MAX_SCRIPTS):
    page = fetch(target, timeout, MAX_HTML_BYTES, "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5")
    if page["error"]:
        return {"error": f"could not fetch target: {page['error']}"}

    findings = {}
    stats = {"html_bytes": len(page["body"]), "scripts_ok": 0, "scripts_skipped": 0,
             "script_bytes": 0, "inline_scripts": 0, "secret_hits": 0}
    header_checks(page["headers"], page["final_url"], findings)

    html = page["body"].decode("utf-8", "replace")
    parser = PageParser()
    try:
        parser.feed(html)
    except Exception:  # noqa: BLE001
        pass
    stats["inline_scripts"] = len(parser.inline_scripts)
    for idx, txt in parser.inline_scripts:
        if txt.strip():
            scan_text(txt, f"inline <script> #{idx + 1} · {page['final_url']}", findings, stats)

    final_host = urlsplit(page["final_url"]).hostname or ""
    seen, script_urls = set(), []
    for src in parser.scripts:
        u = urljoin(page["final_url"], src)
        pu = urlsplit(u)
        if pu.scheme not in ("http", "https") or (pu.hostname or "") != final_host:
            stats["scripts_skipped"] += 1
            continue
        clean = u.split("#")[0]
        if clean in seen:
            continue
        seen.add(clean)
        script_urls.append(clean)

    scripts_report = []
    for u in script_urls[:max_scripts]:
        time.sleep(REQUEST_DELAY_S)
        r = fetch(u, timeout, MAX_SCRIPT_BYTES, "application/javascript,text/javascript,*/*;q=0.5")
        if r["error"]:
            scripts_report.append({"url": u, "status": r["error"], "bytes": 0})
            stats["scripts_skipped"] += 1
            continue
        stats["scripts_ok"] += 1
        stats["script_bytes"] += len(r["body"])
        scripts_report.append({"url": u, "status": r["status"], "bytes": len(r["body"])})
        scan_text(r["body"].decode("utf-8", "replace"), u, findings, stats)
    stats["scripts_skipped"] += max(0, len(script_urls) - max_scripts)

    flist = sorted(findings.values(), key=lambda f: (SEV_ORDER[f["severity"]], f["rule"]))
    score, grade, counts = score_findings(flist)

    header_rows = [
        {"name": "Strict-Transport-Security", "state": "ok" if "strict-transport-security" in page["headers"] else "missing",
         "value": (page["headers"].get("strict-transport-security") or [None])[0]},
        {"name": "Content-Security-Policy", "state": "ok" if "content-security-policy" in page["headers"] else "missing",
         "value": (page["headers"].get("content-security-policy") or [None])[0]},
        {"name": "X-Content-Type-Options", "state": "ok" if (page["headers"].get("x-content-type-options") or [""])[0].strip().lower() == "nosniff" else "missing",
         "value": (page["headers"].get("x-content-type-options") or [None])[0]},
        {"name": "X-Frame-Options", "state": "ok" if "x-frame-options" in page["headers"] else "missing",
         "value": (page["headers"].get("x-frame-options") or [None])[0]},
        {"name": "Access-Control-Allow-Origin", "state": "ok" if "access-control-allow-origin" not in page["headers"] else "note",
         "value": (page["headers"].get("access-control-allow-origin") or [None])[0]},
        {"name": "Referrer-Policy", "state": "ok" if "referrer-policy" in page["headers"] else "note",
         "value": (page["headers"].get("referrer-policy") or [None])[0]},
        {"name": "Server", "state": "note", "value": (page["headers"].get("server") or [None])[0]},
    ]

    return {
        "target": target,
        "final_url": page["final_url"],
        "status": page["status"],
        "scanned_at": dt.datetime.now(KST).strftime("%Y-%m-%d %H:%M KST"),
        "scanner_version": SCANNER_VERSION,
        "score": score,
        "grade": grade,
        "counts": counts,
        "findings": flist,
        "header_rows": header_rows,
        "scripts": scripts_report,
        "stats": stats,
        "disclaimer": DISCLAIMER,
    }


# --------------------------------------------------------------------------
# Self-test (no network)
# --------------------------------------------------------------------------
def self_test():
    ok = True

    def check(name, cond):
        nonlocal ok
        print(("  PASS  " if cond else "  FAIL  ") + name)
        ok = ok and cond

    print("scanner.py self-test (offline, no network requests)")
    # 1) public-host guard refuses private / loopback targets
    for host, expect_ok in (("127.0.0.1", False), ("localhost", False), ("10.0.0.5", False),
                            ("192.168.0.1", False), ("169.254.169.254", False)):
        good, reason, _ = check_public_host(host)
        check(f"refuse non-public host {host} ({reason})", good is False)
    # 2) IPv4/IPv6 literal forms
    check("refuse [::1]", check_public_host("::1")[0] is False)
    # 3) secret regexes fire on synthetic samples and stay in the right rule
    def first_rule(sample):
        spans = []
        for rule in RULES:
            for m in rule["rx"].finditer(sample):
                s, e = m.span()
                if any(s < ae and as_ < e for as_, ae in spans):
                    continue
                spans.append((s, e))
                return rule["id"], m.group(0)
        return None, None

    samples = {
        "stripe_live": "const k = 'sk_live_" + "51AbCdEfGhIjKlMnOpQrStUv" + "';",
        "stripe_test": "const k = 'sk_test_" + "51AbCdEfGhIjKlMnOpQrStUv" + "';",
        "anthropic": "const k = 'sk-ant-api03-" + "A" * 30 + "';",
        "openai": "const k = 'sk-proj-" + "B" * 30 + "';",
        "google_api": "const k = 'AIza" + "Sy" + "C" * 33 + "';",
        "github": "const k = 'ghp_" + "a" * 36 + "';",
        "aws": "const k = 'AKIA" + "IOSFODNN7EXAMPL" + "E';",
        "slack": "const k = 'xoxb-" + "1234567890" + "-abcdefghij';",
        "private_key": "-----BEGIN RSA PRIVATE KEY-----",
        "supabase_url": "https://abcdefghijklmnopqrst.supabase.co/auth/v1",
        "sourcemap": "//# sourceMappingURL=index-4f2a.js.map",
    }
    for want, text in samples.items():
        got, _ = first_rule(text)
        check(f"pattern {want:<14} → {got}", got == want)
    # 4) JWT role detection: service_role vs anon
    def b64(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")

    hdr = b64({"alg": "HS256", "typ": "JWT"})
    sr = hdr + "." + b64({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "service_role"}) + ".c2lnbmF0dXJl"
    an = hdr + "." + b64({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": "anon"}) + ".c2lnbmF0dXJl"
    f1, s1 = {}, {"secret_hits": 0}
    scan_text(f"const x='{sr}'", "test", f1, s1)
    only = list(f1.values())[0]
    check("JWT service_role → critical", only["severity"] == "critical" and "service_role" in only["title"])
    check("masked output hides the token value", sr not in json.dumps(only))
    f2, s2 = {}, {"secret_hits": 0}
    scan_text(f"const x='{an}'", "test", f2, s2)
    only2 = list(f2.values())[0]
    check("JWT anon → info (normal, RLS wording)", only2["severity"] == "info" and "RLS" in only2["detail"])
    # 5) overlap: stripe key is not double-counted as an OpenAI key
    f3, s3 = {}, {"secret_hits": 0}
    scan_text(samples["stripe_live"], "test", f3, s3)
    check("sk_live_ not double-counted as generic sk-", len(f3) == 1 and s3["secret_hits"] == 1)
    # 6) sklearn-free: scoring
    sc, gr, _ = score_findings([{"severity": "critical"}, {"severity": "medium"}, {"severity": "info"}])
    check("score math (100-30-8=62 → D)", sc == 62 and gr == "D")
    # 7) target normalisation
    check("normalize adds https://", normalize_target("example.com") == "https://example.com/")
    check("refuses non-http scheme", normalize_target("ftp://example.com") is None)
    print("SELF-TEST:", "ALL PASS" if ok else "FAILED")
    return 0 if ok else 1


# --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Launch Leak Check — safe, passive public-surface scanner (headers + client bundle hints).",
        epilog=DISCLAIMER,
    )
    ap.add_argument("url", nargs="?", help="public URL to check (e.g. https://example.com)")
    ap.add_argument("--json", metavar="PATH", help="write a masked JSON summary to this path")
    ap.add_argument("--timeout", type=float, default=12.0, help="per-request timeout in seconds (default 12)")
    ap.add_argument("--max-scripts", type=int, default=MAX_SCRIPTS, help=f"max script files to fetch (default {MAX_SCRIPTS})")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    ap.add_argument("--self-test", action="store_true", help="run offline regex/guard tests and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()
    if not args.url:
        ap.print_help()
        return 2

    target = normalize_target(args.url)
    if not target:
        print(f"refused: '{args.url}' is not an http(s) URL", file=sys.stderr)
        return 2
    host = urlsplit(target).hostname
    good, reason, _ips = check_public_host(host)
    if not good:
        print(f"refused: {host} — {reason}. This scanner only checks public internet hosts.", file=sys.stderr)
        return 2

    result = run_scan(target, timeout=args.timeout, max_scripts=max(0, args.max_scripts))
    if "error" in result:
        print(result["error"], file=sys.stderr)
        return 1

    use_color = (not args.no_color) and sys.stdout.isatty()
    print(render_report(result, use_color=use_color))

    if args.json:
        safe = {
            "target": result["target"], "final_url": result["final_url"], "status": result["status"],
            "scanned_at": result["scanned_at"], "scanner_version": result["scanner_version"],
            "score": result["score"], "grade": result["grade"], "counts": result["counts"],
            "stats": result["stats"], "scripts": result["scripts"],
            "header_rows": result["header_rows"],
            "findings": [
                {k: f.get(k) for k in ("rule", "severity", "title", "detail", "sample", "fix", "locations", "count")}
                for f in result["findings"]
            ],
            "disclaimer": result["disclaimer"],
        }
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(safe, fh, ensure_ascii=False, indent=1)
        print(f"\nJSON summary written: {args.json}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
