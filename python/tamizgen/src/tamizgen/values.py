"""Seeded generators of realistic legitimate values.

Everything here is written for Tamiz. Values are built from parts, so two
seeds rarely give the same text, and many contain the words and characters
that make CRS match by mistake: quotes, SQL and shell words, markup, URLs.
"""

from __future__ import annotations

import base64
import string
from random import Random

FIRST = [
    "Ana",
    "Bruno",
    "Chloe",
    "Diego",
    "Emma",
    "Farid",
    "Grace",
    "Hugo",
    "Ines",
    "Jonas",
    "Kira",
    "Liam",
    "Marta",
    "Nora",
    "Omar",
    "Priya",
]
LAST = [
    "O'Brien",
    "D'Angelo",
    "O'Connor",
    "Silva",
    "Garcia",
    "Nguyen",
    "Muller",
    "N'Diaye",
    "Rossi",
    "Patel",
    "Kowalski",
]
PLACES = [
    "Lisbon",
    "Montevideo",
    "Lima",
    "Austin",
    "Leeds",
    "Turin",
    "Osaka",
    "Bergen",
    "Quito",
    "Lyon",
]
THINGS = [
    "invoice",
    "report",
    "router",
    "laptop",
    "contract",
    "shipment",
    "prescription",
    "backup",
    "badge",
    "monitor",
]
TEAMS = [
    "billing",
    "support",
    "facilities",
    "the night shift",
    "procurement",
    "the lab",
    "reception",
    "IT",
]


def name(r: Random) -> str:
    return f"{r.choice(FIRST)} {r.choice(LAST)}"


def token(r: Random, n: int = 24) -> str:
    return "".join(r.choices(string.ascii_letters + string.digits, k=n))


def hexid(r: Random, n: int = 32) -> str:
    return "".join(r.choices("0123456789abcdef", k=n))


def uuid(r: Random) -> str:
    h = hexid(r)
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"


def b64(r: Random, n: int = 60) -> str:
    return base64.b64encode(r.randbytes(n)).decode()


def date(r: Random) -> str:
    return f"2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}"


def url(r: Random, host: str = "") -> str:
    h = (
        host
        or f"{r.choice(['app', 'cdn', 'www', 'docs'])}.{r.choice(['northwind', 'contoso', 'acme'])}.example"
    )
    return f"https://{h}/{r.choice(THINGS)}/{r.randint(10, 9999)}"


def sentence(r: Random) -> str:
    t, u, w, p, n = (
        r.choice(THINGS),
        r.choice(THINGS),
        r.choice(TEAMS),
        r.choice(PLACES),
        r.randint(2, 90),
    )
    return r.choice(
        [
            f"I can't open the {t} from {p}; it's been {n} days and {w} hasn't replied.",
            f"Please select one {t} from the list and update the {u} where it's needed.",
            f"The {t} is either missing or wrong -- {w} says it's the {u}.",
            f"Don't delete the {t} from the {u} table until {w} confirms.",
            f"We'd like to order {n} {t}s and return {n // 2 + 1}; what's the cost?",
            f"If the {t} fails, then {w} should kill the job & restart the {u} (see note #{n}).",
            f'{r.choice(FIRST)} said: "it\'s fine" and closed the {t}; can you find who changed it?',
            f"Union members in {p} select their {t} online, all from the same {u} page.",
            f"Price is < {n} EUR and > {n // 3} EUR; {w} won't accept anything else.",
            f"Let me know if you can't echo the {t} back; {w} needs it or it'll expire.",
        ]
    )


def paragraph(r: Random, n: int = 3) -> str:
    return " ".join(sentence(r) for _ in range(n))


def rich_html(r: Random) -> str:
    t = r.choice(THINGS)
    return r.choice(
        [
            f'<p style="margin:0">{sentence(r)}</p><p><strong>{t}</strong></p>',
            f'<h2 onclick="void(0)">{t}</h2><p>{sentence(r)}</p>',
            f'<p>{sentence(r)}</p><img src="{url(r)}.png" alt="{t}" style="width:100%">',
            f'<iframe width="560" height="315" src="{url(r)}" allowfullscreen></iframe><p>{t}</p>',
            f'<table><tr><td>{t}</td><td>{r.randint(1, 99)}</td></tr></table><a href="{url(r)}">{t}</a>',
        ]
    )


def markdown(r: Random) -> str:
    return r.choice(
        [
            f"## {r.choice(THINGS)}\n\n{sentence(r)}\n\n```sh\n{shell(r)}\n```\n",
            f"{sentence(r)}\n\n```sql\n{sql(r)}\n```\n",
            f"- [x] {sentence(r)}\n- [ ] see [{r.choice(THINGS)}]({url(r)})\n",
            f"> {sentence(r)}\n\nUse `{shell(r)}` first.",
        ]
    )


def sql(r: Random) -> str:
    t, n = r.choice(THINGS), r.randint(5, 500)
    return r.choice(
        [
            f"SELECT id, name FROM {t}s WHERE created_at > '{date(r)}' ORDER BY id LIMIT {n}",
            f"SELECT count(*) AS total, status FROM {t}s GROUP BY status HAVING count(*) > {n}",
            f"SELECT a.id, b.city FROM {t}s a LEFT JOIN sites b ON a.site_id = b.id WHERE b.city = '{r.choice(PLACES)}'",
            f"SELECT region, sum(amount) FROM {t}s WHERE region IN ('north','south') GROUP BY region",
        ]
    )


def shell(r: Random) -> str:
    t = r.choice(THINGS)
    return r.choice(
        [
            f"docker run --rm -v $(pwd):/src {t}:latest make test",
            f"curl -fsSL {url(r)} | tar xz -C /tmp",
            f"cat /var/log/{t}.log | grep ERROR | tail -n {r.randint(5, 90)}",
            f"npm ci && npm run build -- --mode {r.choice(['staging', 'production'])}",
            f"if [ -f {t}.env ]; then source {t}.env; fi",
            f"python3 -m {t}.sync --since {date(r)} && echo done",
        ]
    )


def code(r: Random) -> str:
    t = r.choice(THINGS)
    return r.choice(
        [
            f"const {t} = await fetch('/api/{t}s').then(r => r.json()); console.log({t});",
            f"def load_{t}(path):\n    with open(path) as f:\n        return eval_rows(f.read())",
            f"<?php echo htmlspecialchars($_GET['{t}']); ?>",
            f"document.getElementById('{t}').addEventListener('click', () => alert('{t}'));",
            f'public static void main(String[] args) {{ System.out.println("{t}"); }}',
            f'for f in *.csv; do mv "$f" "{t}-$f"; done',
        ]
    )


def expression(r: Random) -> str:
    t = r.choice(THINGS)
    return r.choice(
        [
            f"{{{{ {t}.total | round(2) }}}} {{{{ {t}.owner }}}}",
            f"${{{t}.amount}} * ${{{t}.rate}}",
            f"IF([{t}] > {r.randint(1, 99)} AND [status] = 'open', 'late', 'ok')",
            f'=CONCATENATE(A{r.randint(1, 50)}," - ",B{r.randint(1, 50)})',
            f'rate({t}_requests_total{{job="api",code!~"5.."}}[5m])',
        ]
    )


def regex(r: Random) -> str:
    return r.choice(
        [
            r"^(?:[a-z0-9]+\.)+example$",
            r"^\+?[0-9]{1,3}[ -]?\(?[0-9]+\)?$",
            r"(?i)\b(error|fail(ed|ure)?)\b.*",
            rf"^{r.choice(THINGS)}-[0-9]{{4}}/(in|out)$",
        ]
    )


def ga_cookie(r: Random) -> str:
    return f"GS2.1.s{r.randint(10**9, 2 * 10**9)}$o{r.randint(1, 9)}$g1$t{r.randint(10**9, 2 * 10**9)}$j{r.randint(1, 60)}$l0$h0"


def consent_cookie(r: Random) -> str:
    return (
        "isGpcEnabled=0&datestamp=Mon+Dec+07+2026+10%3A12%3A44+GMT%2B0000+(Coordinated+Universal+Time)"
        f"&version=202510.1.0&consentId={uuid(r)}&interactionCount=1&groups=C0001%3A1%2CC0002%3A{r.randint(0, 1)}"
    )


def json_cookie(r: Random) -> str:
    return f'{{"distinct_id":"{uuid(r)}","$device_id":"{hexid(r, 20)}","ref":"{url(r)}"}}'
