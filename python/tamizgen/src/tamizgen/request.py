"""A structured HTTP request that can be edited field by field and encoded."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode
from xml.sax.saxutils import escape

BOUNDARY = "----WebKitFormBoundaryq7Tz1mR4cKx9LbVe"

BROWSERS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.6 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
)

# A slot names one editable value: ("query", key), ("body", path...) or ("cookie", key).
Slot = tuple[str | int, ...]


@dataclass
class Request:
    method: str
    path: str
    host: str
    query: dict[str, str] = field(default_factory=dict[str, str])
    cookies: dict[str, str] = field(default_factory=dict[str, str])
    headers: dict[str, str] = field(default_factory=dict[str, str])
    kind: str = ""  # json, form, multipart, xml or empty
    body: Any = None
    agent: str = BROWSERS[0]

    def slots(self) -> list[Slot]:
        """Every place that holds a string value."""
        out: list[Slot] = [("query", k) for k in self.query]
        out += [("cookie", k) for k in self.cookies]

        def walk(v: Any, path: Slot) -> None:
            if isinstance(v, dict):
                for k, c in v.items():  # pyright: ignore[reportUnknownVariableType]
                    walk(c, (*path, str(k)))  # pyright: ignore[reportUnknownArgumentType]
            elif isinstance(v, list):
                for i, c in enumerate(v):  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
                    walk(c, (*path, i))
            elif isinstance(v, str):
                out.append(path)

        walk(self.body, ("body",))
        return out

    def value(self, slot: Slot) -> str:
        if slot[0] == "query":
            return self.query[str(slot[1])]
        if slot[0] == "cookie":
            return self.cookies[str(slot[1])]
        node = self.body
        for part in slot[1:]:
            node = node[part]
        return str(node)

    def with_value(self, slot: Slot, value: str) -> Request:
        r = copy.deepcopy(self)
        if slot[0] == "query":
            r.query[str(slot[1])] = value
        elif slot[0] == "cookie":
            r.cookies[str(slot[1])] = value
        else:
            node = r.body
            for part in slot[1:-1]:
                node = node[part]
            node[slot[-1]] = value
        return r

    def encode(self) -> dict[str, Any]:
        """The request in the shape of the bench cases and tamiz replay."""
        uri = quote(self.path, safe="/:@!$&'()*+,;=~-._")
        if self.query:
            uri += "?" + urlencode(self.query)
        headers = {
            "Host": self.host,
            "User-Agent": self.agent,
            "Accept": "application/json, text/plain, */*" if self.kind == "json" else "*/*",
            "Accept-Language": "en-US,en;q=0.9",
        }
        body = ""
        if self.kind == "json":
            headers["Content-Type"] = "application/json"
            body = json.dumps(self.body, ensure_ascii=False, separators=(",", ":"))
        elif self.kind == "form":
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(self.body)
        elif self.kind == "multipart":
            headers["Content-Type"] = f"multipart/form-data; boundary={BOUNDARY}"
            for k, v in self.body.items():
                body += f'--{BOUNDARY}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
            body += f"--{BOUNDARY}--\r\n"
        elif self.kind == "xml":
            headers["Content-Type"] = "text/xml; charset=utf-8"
            body = '<?xml version="1.0" encoding="utf-8"?>' + to_xml(self.body)
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        headers.update(self.headers)
        out: dict[str, Any] = {
            "method": self.method,
            "uri": uri,
            "headers": [{"name": k, "value": v} for k, v in headers.items()],
        }
        if body:
            # Engines need the length to read a body.
            out["headers"].append({"name": "Content-Length", "value": str(len(body.encode()))})
            out["body"] = body
        return out


def to_xml(node: dict[str, Any]) -> str:
    out = ""
    for tag, v in node.items():
        name = tag.split(" ")[0]
        inner = to_xml(v) if isinstance(v, dict) else escape(str(v))  # pyright: ignore[reportUnknownArgumentType]
        out += f"<{tag}>{inner}</{name}>"
    return out
