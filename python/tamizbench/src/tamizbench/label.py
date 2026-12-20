"""Propose a label for a cluster from production behavior and attack signals.

The proposal is never final: the operator of the WAF reviews it (ADR 0013).
A cluster that production served (status below 400) and that carries no
attack signal is proposed as a false positive. A cluster with an attack
signal that production blocked or answered with 404 is proposed as an
attack. Everything else is left for review: a 404 without a signal is a probe
for something that does not exist, which is not evidence of legitimate use.
"""

from __future__ import annotations

import re
from typing import Any

from tamizbench.cluster import Cluster, header, items

# Paths that scanners request and real applications behind the WAF do not serve.
SCANNER_PATH = re.compile(
    r"(?i)(/\.(env|git|svn|hg|aws|ssh|docker|vscode|idea|DS_Store|htaccess|htpasswd)\b"
    r"|/wp-(admin|login|content|includes|config)|/xmlrpc\.php|phpinfo|/phpmyadmin|/cgi-bin/"
    r"|/vendor/phpunit|/actuator|/server-status|/solr/|/boaform|/HNAP1|/owa/|/autodiscover"
    r"|\.(bak|old|orig|sql|log|swp|backup|save|tar|tgz|zip|7z|rar)$|/config\.(json|yml|yaml|php)$"
    r"|/(admin|manager|console)/(login|html)|/@fs/|/etc/passwd|/proc/self"
    r"|credentials|\.netrc|docker-compose|\.(ya?ml|ini|conf|toml|pem|key|p12|kdbx)$|/\.[a-z]+rc$)"
)

# Payload fragments that are not plausible in legitimate values.
PAYLOAD = re.compile(
    r"(?i)(\.\./|%2e%2e|<script|javascript:|onerror\s*=|\bunion\b.{0,20}\bselect\b|\bsleep\s*\("
    r"|\$\{jndi:|\$\{\$|;\s*(wget|curl|nc|bash|sh)\b|\|\s*(nc|sh|bash)\b|`[^`]{2,}`|\$\([^)]+\)"
    r"|/etc/(passwd|shadow)|php://|data://|expect://|base64_decode|eval\(|system\(|cmd\.exe"
    r"|/bin/(sh|bash)|\bselect\b.{1,40}\bfrom\b|' or '?\d|\bor 1=1\b|xp_cmdshell)"
)

SCANNER_AGENT = re.compile(
    r"(?i)(nikto|sqlmap|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|ffuf|feroxbuster"
    r"|httpx|scanner|censys|shodan|paloalto|expanse|l9explore|odin|internet-measurement"
    r"|fuzz faster u fool)"
)


def attack_signals(event: dict[str, Any]) -> list[str]:
    req = event["request"]
    out: list[str] = []
    if SCANNER_PATH.search(req.get("path") or req["uri"]):
        out.append("scanner-path")
    matches = items(event.get("matches"))
    for m in matches:
        v = str(m.get("matched_value") or m.get("data") or "")
        if PAYLOAD.search(v):
            out.append("payload")
            break
    if PAYLOAD.search(req["uri"]):
        out.append("payload-in-uri")
    agent = header(req, "user-agent")
    if SCANNER_AGENT.search(agent) or any(m.get("rule_id") == 913100 for m in matches):
        out.append("scanner-agent")
    return sorted(set(out))


def propose(c: Cluster) -> tuple[str, list[str]]:
    """Return (proposal, reasons). proposal is false_positive, attack or review."""
    signals: set[str] = set()
    for e in c.events:
        signals.update(attack_signals(e))
    blocked = c.blocked_share()
    missing = c.share(lambda s: s == 404)
    served = c.share(lambda s: 100 <= s < 400)
    reasons = [
        *sorted(signals),
        f"blocked={blocked:.2f}",
        f"404={missing:.2f}",
        f"served={served:.2f}",
    ]
    if signals and blocked + missing >= 0.95:
        return "attack", reasons
    if not signals and served >= 0.95:
        return "false_positive", reasons
    return "review", reasons
