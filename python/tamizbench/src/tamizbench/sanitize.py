"""Rewrite requests from owned production traffic so they can be published.

Values that identify people, sessions or machines are replaced by generated
values of the same shape: the replacement is derived from the original with a
keyed hash, so one original value maps to the same replacement everywhere and
a request keeps its internal consistency. Hosts are mapped through a host map
kept with the private data. Every replaced original is remembered so that the
leak check can prove none of them reaches a published case.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import quote, unquote

VERSION = "tamizbench-sanitizer/0.1.0"

# Headers that are kept when no rule matched them. They describe the client
# software and the request format, not the person or the network path. Any
# other header is dropped unless a rule matched it, in which case its value is
# sanitized like any other value. Headers a CDN adds in front of the WAF
# (cdn-loop, cf-visitor) are not kept: operators exclude them globally, and
# keeping them made unrelated requests block on 920274 at PL4.
SAFE_HEADERS = frozenset(
    {
        "host",
        "user-agent",
        "accept",
        "accept-charset",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-encoding",
        "content-length",
        "content-type",
        "dnt",
        "expect",
        "if-match",
        "if-modified-since",
        "if-none-match",
        "if-range",
        "keep-alive",
        "next-router-prefetch",
        "next-router-segment-prefetch",
        "next-router-state-tree",
        "next-url",
        "origin",
        "pragma",
        "priority",
        "purpose",
        "range",
        "referer",
        "rsc",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
        "sec-gpc",
        "sec-purpose",
        "te",
        "transfer-encoding",
        "upgrade",
        "upgrade-insecure-requests",
        "x-forwarded-proto",
        "x-http-method-override",
        "x-requested-with",
    }
)
URL_HEADERS = frozenset({"referer", "origin"})

_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")
_IPV4 = re.compile(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")
_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b")
_HEX = re.compile(r"\b[0-9a-fA-F]{16,}\b")
# Opaque tokens: long runs of letters, digits and token punctuation that mix
# character classes. Plain words and dates do not match.
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/.~]{20,}={0,2}")
_LONG_NUMBER = re.compile(r"\b\d{6,}\b")
# The host of an absolute URL (scheme, optional user info, host).
_URL = re.compile(r"(?i)^([a-z][a-z0-9+.-]{1,15}://[^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$")
_URL_HOST = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15}://(?:[^/\s?#@]*@)?)([a-z0-9.-]+\.[a-z]{2,})")
# Argument names that carry personal data or free text written by a person.
FREE_TEXT_ARG = re.compile(
    r"(?i)(name|mail|phone|tel|mobile|message|msg|comment|address|subject|text|content|body"
    r"|user|login|nick|company|city|zip|postal"
    # Spanish and Portuguese contact form fields.
    r"|nombre|nome|apellido|sobrenome|correo|telefono|tel[eé]fono|celular|mensaje|mensagem"
    r"|comentario|coment[aá]rio|direcci[oó]n|endere[cç]o|asunto|assunto|empresa|ciudad|cidade)"
)


def _mixed(s: str) -> bool:
    classes = sum(
        (
            any(c.islower() for c in s),
            any(c.isupper() for c in s),
            any(c.isdigit() for c in s),
        )
    )
    return classes >= 2


@dataclass
class Sanitizer:
    """Deterministic rewriting of request values.

    key: secret kept with the private data; without it the mapping from
    replacements back to originals cannot be recomputed.
    hosts: original host (lowercase) to public host, for example
    photos.example.com to photos.example.
    brands: words that identify the operator (domain labels) and must not
    appear in a published case.
    """

    key: bytes
    hosts: dict[str, str]
    brands: frozenset[str] = frozenset()
    replaced: set[str] = field(default_factory=set[str])

    # Generated values ------------------------------------------------------

    def _digest(self, kind: str, value: str) -> bytes:
        return hmac.new(self.key, f"{kind}\x00{value}".encode(), hashlib.sha256).digest()

    def _shape(self, kind: str, value: str) -> str:
        """A value with the same length and character class at each position."""
        d = self._digest(kind, value)
        out: list[str] = []
        for i, c in enumerate(value):
            b = d[i % len(d)] ^ (i * 31 % 256)
            if c.isdigit():
                out.append(str(b % 10))
            elif c.islower():
                out.append(chr(ord("a") + b % 26))
            elif c.isupper():
                out.append(chr(ord("A") + b % 26))
            else:
                out.append(c)
        return "".join(out)

    def _remember(self, original: str) -> None:
        if len(original) >= 3:
            self.replaced.add(original)

    # Value rewriting --------------------------------------------------------

    def host(self, host: str) -> str:
        h = host.lower()
        name, _, port = h.partition(":")
        mapped = self.hosts.get(name)
        if mapped is None:
            mapped = "unknown-" + self._shape("host", name)[:8].lower() + ".example"
        self._remember(name)
        return mapped + (":" + port if port else "")

    def text(self, value: str, opaque: bool = True) -> str:
        """Sanitize a header value, cookie value or argument value.

        opaque: also replace addresses, opaque tokens and long numbers. Off
        for values such as User-Agent, where version strings look like tokens
        or addresses but carry no identity and are part of what rules inspect.
        """

        def sub(kind: str, pattern: re.Pattern[str], s: str) -> str:
            def repl(m: re.Match[str]) -> str:
                original = m.group(0)
                self._remember(original)
                return self._shape(kind, original)

            return pattern.sub(repl, s)

        def token(m: re.Match[str]) -> str:
            t = m.group(0)
            if t.count("/") > 2:
                # A URL or path inside a value: treat each segment the way
                # path() treats it, so a segment is replaced everywhere or nowhere.
                return "/".join(_TOKEN.sub(token, seg) for seg in t.split("/"))
            if not _mixed(t):
                return t
            self._remember(t)
            return self._shape("token", t)

        # Mapped hosts are swapped for placeholders while the patterns run, so
        # a public host name is never rewritten as if it were a token.
        protected: list[str] = []

        def protect(public: str) -> str:
            protected.append(public)
            return f"\x00{len(protected) - 1}\x00"

        s = value
        for orig in sorted(self.hosts, key=len, reverse=True):
            if orig in s.lower():
                public = self.hosts[orig]
                s = re.sub(re.escape(orig), lambda _m, p=public: protect(p), s, flags=re.IGNORECASE)
                self._remember(orig)
        s = _URL_HOST.sub(lambda m: m.group(1) + protect(self._url_host(m.group(2))), s)
        s = _EMAIL.sub(self._email, s)
        s = sub("jwt", _JWT, s)
        s = sub("uuid", _UUID, s)
        if opaque:
            s = _IPV4.sub(self._ipv4, s)
            s = _IPV6.sub(self._ipv6, s)
        s = sub("hex", _HEX, s)
        if opaque:
            s = _TOKEN.sub(token, s)
            s = sub("number", _LONG_NUMBER, s)
        for brand in self.brands:
            if brand in s.lower():
                s = re.sub(re.escape(brand), "example", s, flags=re.IGNORECASE)
        return re.sub(r"\x00(\d+)\x00", lambda m: protected[int(m.group(1))], s)

    def _url_host(self, host: str) -> str:
        """A host found in a URL that the host map does not cover: published
        cases name no third-party site either."""
        low = host.lower()
        if low.endswith(".example") or low in ("localhost",):
            return host
        self._remember(low)
        return "site-" + self._shape("urlhost", low).replace(".", "")[:8].lower() + ".example"

    def _email(self, m: re.Match[str]) -> str:
        self._remember(m.group(0))
        local = self._shape("email", m.group(0).split("@", 1)[0])
        return f"{local.lower()}@mail.example"

    def _ipv4(self, m: re.Match[str]) -> str:
        self._remember(m.group(0))
        return f"192.0.2.{self._digest('ipv4', m.group(0))[0] % 254 + 1}"

    def _ipv6(self, m: re.Match[str]) -> str:
        self._remember(m.group(0))
        return f"2001:db8::{self._digest('ipv6', m.group(0))[0]:x}"

    def encoded(self, raw: str, plus_is_space: bool = False) -> str:
        """Sanitize a percent-encoded value and encode it the way it came.

        Characters that the original carried unencoded stay unencoded, so the
        engine sees the same mix of raw and encoded bytes.
        """
        decoded = unquote(raw.replace("+", " ") if plus_is_space else raw)
        clean = self.text(decoded)
        if clean == decoded:
            return raw
        return self._reencode(raw, clean, plus_is_space)

    def free_text(self, value: str) -> str:
        """Scramble every letter and digit of a value, keeping punctuation and
        spaces, so names and messages written by people never survive."""
        clean = self.text(value)
        if clean.strip():
            self._remember(value.strip())
        return self._shape("free", clean)

    def argument(self, name: str, raw: str, matched: bool) -> str:
        """Sanitize one encoded argument value.

        Free text (a value with spaces, or a value of an argument that names
        personal data) is scrambled unless a rule matched it; a matched value of
        a personal-data argument is scrambled too, and the replay check rejects
        the case if that changes what the rules detect.
        """
        decoded = unquote(raw.replace("+", " "))
        personal = bool(FREE_TEXT_ARG.search(unquote(name)))
        if personal or (not matched and " " in decoded.strip()):
            return self._reencode(raw, self.free_text(decoded), plus_is_space=True)
        return self.encoded(raw, plus_is_space=True)

    def _reencode(self, raw: str, clean: str, plus_is_space: bool) -> str:
        raw_chars = set(re.sub(r"%[0-9A-Fa-f]{2}", "", raw)) - {"%"}
        safe = "".join(c for c in raw_chars if not c.isalnum())
        out = quote(clean, safe=safe)
        if plus_is_space and "+" in raw:
            out = out.replace("%20", "+")
        return out

    def path(self, path: str) -> str:
        return "/".join(self.encoded(seg) if seg else seg for seg in path.split("/"))

    def query(self, query: str, matched: frozenset[str] = frozenset()) -> str:
        """matched: lowercase argument names a rule matched."""
        if not query:
            return query
        pairs: list[str] = []
        for pair in query.split("&"):
            name, eq, value = pair.partition("=")
            if eq:
                hit = unquote(name).lower() in matched
                pairs.append(self.encoded(name) + eq + self.argument(name, value, hit))
            else:
                pairs.append(self.encoded(name))
        return "&".join(pairs)

    def url(self, value: str) -> str:
        """A URL value (Referer, Origin): the path like a request path and the
        query like a request query, so free text in it is scrambled too."""
        m = _URL.match(value)
        if m is None:
            return self.text(value)
        base, path, query, fragment = m.group(1), m.group(2), m.group(3), m.group(4)
        out = self.text(base) + self.path(path)
        if query:
            out += "?" + self.query(query[1:])
        if fragment:
            out += self.text(fragment)
        return out

    def body(self, body: str, content_type: str, matched: set[tuple[str, str]]) -> str:
        """Sanitize a request body by content type.

        Form bodies follow the query rules and JSON bodies are walked value by
        value; any other body is scrambled unless a rule matched it.
        """
        args = frozenset(k for c, k in matched if c in ("ARGS", "ARGS_NAMES"))
        ctype = content_type.split(";")[0].strip().lower()
        if ctype == "application/x-www-form-urlencoded":
            return self.query(body, args)
        if ctype == "application/json" or ctype.endswith("+json"):
            try:
                doc = json.loads(body)
            except ValueError:
                pass
            else:
                return json.dumps(self._json(doc, "json", args), separators=(",", ":"))
        if any(c in ("REQUEST_BODY", "ARGS", "XML", "FILES") for c, _ in matched):
            return self.text(body)
        return self.free_text(body)

    def _json(self, value: Any, key: str, matched: frozenset[str], personal: bool = False) -> Any:
        """Sanitize one JSON value.

        key: the variable name the engines give it (json.a.b, json.a.array_0).
        personal: an ancestor key names personal data; array items inherit it.
        Object keys go through text() like argument names, and numbers are
        sanitized as text when they are long or personal.
        """
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            for k, v in cast(dict[str, Any], value).items():
                child = personal or bool(FREE_TEXT_ARG.search(k))
                out[self.text(k)] = self._json(v, f"{key}.{k}", matched, child)
            return out
        if isinstance(value, list):
            seq = cast(list[Any], value)
            return [self._json(v, f"{key}.array_{i}", matched, personal) for i, v in enumerate(seq)]
        if isinstance(value, bool) or value is None:
            return value
        if isinstance(value, int | float):
            raw = str(value)
            if not personal and not _LONG_NUMBER.search(raw):
                return value
            clean = self.free_text(raw) if personal else self.text(raw)
            try:
                return int(clean) if isinstance(value, int) else float(clean)
            except ValueError:
                return clean
        text = str(value)
        hit = re.sub(r"array_\d+", "array_{n}", key.lower()) in matched
        if personal or (not hit and " " in text.strip()):
            return self.free_text(text)
        return self.text(text)

    def cookie(self, value: str, matched: set[str]) -> str | None:
        """Keep only cookies a rule matched, with sanitized values.

        Dropped values go through text() with the result discarded: that
        records the identifiers inside them for the leak check without
        recording ordinary words such as a theme name.
        """
        kept: list[str] = []
        for part in value.split(";"):
            name, eq, v = part.strip().partition("=")
            if name.lower() in matched:
                kept.append(name + eq + self.text(v))
            elif v:
                self.text(v)
        return "; ".join(kept) if kept else None

    def request(self, req: dict[str, Any], matched: set[tuple[str, str]]) -> dict[str, Any]:
        """Sanitize a request in the case schema shape.

        matched: (collection, lowercase key) pairs that rules matched, for
        example ("REQUEST_HEADERS", "referer") or ("REQUEST_COOKIES", "sid").
        """
        uri: str = req["uri"]
        path, q, query = uri.partition("?")
        matched_args = frozenset(k for c, k in matched if c in ("ARGS", "ARGS_NAMES"))
        out: dict[str, Any] = {
            "method": req["method"],
            "uri": self.path(path) + (q + self.query(query, matched_args) if q else ""),
        }
        matched_headers = {
            k for c, k in matched if c in ("REQUEST_HEADERS", "REQUEST_HEADERS_NAMES")
        }
        matched_cookies = {
            k for c, k in matched if c in ("REQUEST_COOKIES", "REQUEST_COOKIES_NAMES")
        }
        headers: list[dict[str, str]] = []
        for h in cast(list[dict[str, str]], req.get("headers") or []):
            name = h["name"]
            value = h["value"]
            low = name.lower()
            if low == "host":
                headers.append({"name": "Host", "value": self.host(value)})
            elif low == "cookie":
                c = self.cookie(value, matched_cookies)
                if c is not None:
                    headers.append({"name": name, "value": c})
            elif low not in SAFE_HEADERS and low not in matched_headers:
                # Dropped: record the identifiers in it for the leak check.
                self.text(value)
            elif low in URL_HEADERS:
                headers.append({"name": name, "value": self.url(value)})
            else:
                opaque = low != "user-agent"
                headers.append({"name": name, "value": self.text(value, opaque=opaque)})
        if headers:
            out["headers"] = headers
        if req.get("body"):
            ctype = next((h["value"] for h in headers if h["name"].lower() == "content-type"), "")
            out["body"] = self.body(req["body"], ctype, matched)
        return out


def leaks(document: str, sensitive: set[str], brands: frozenset[str]) -> list[str]:
    """Original values (or operator brand words) found in a document.

    Values shorter than 6 characters count only as whole words, so a short
    original such as a first name is caught without matching inside every
    longer word.
    """
    low = document.lower()
    found = sorted(
        {
            s
            for s in sensitive
            if (s.lower() in low)
            and (len(s) >= 6 or re.search(rf"(?<![a-z0-9]){re.escape(s.lower())}(?![a-z0-9])", low))
        }
    )
    found += sorted(b for b in brands if b in low)
    return found
