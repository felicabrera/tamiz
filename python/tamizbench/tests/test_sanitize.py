"""Sanitizer and leak check: original values never survive, shapes do."""

import json
from pathlib import Path
from urllib.parse import unquote

from tamizbench.cli import brand_words, load_hosts
from tamizbench.sanitize import Sanitizer, leaks

KEY = bytes(32)
UUID = "0b6c3f5e-2d4a-4c1e-9f7b-8a1d2e3f4a5b"
TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl"


def sanitizer() -> Sanitizer:
    return Sanitizer(
        key=KEY,
        hosts={"photos.acme-home.net": "photos.site1.example"},
        brands=frozenset({"acme-home"}),
    )


def test_identifiers_are_replaced_with_the_same_shape() -> None:
    s = sanitizer()
    out = s.text(f"id={UUID} mail=jane.doe@corp.test ip=203.0.113.77 jwt={TOKEN}")
    assert UUID not in out
    assert "jane.doe" not in out
    assert "203.0.113.77" not in out
    assert TOKEN not in out
    new_uuid = out.split()[0].removeprefix("id=")
    assert len(new_uuid) == len(UUID)
    assert [c == "-" for c in new_uuid] == [c == "-" for c in UUID]
    assert "@mail.example" in out
    assert "192.0.2." in out


def test_replacement_is_deterministic_and_keyed() -> None:
    assert sanitizer().text(UUID) == sanitizer().text(UUID)
    other = Sanitizer(key=bytes([1] * 32), hosts={})
    assert other.text(UUID) != sanitizer().text(UUID)


def test_punctuation_survives_so_character_rules_still_fire() -> None:
    raw = "JPcJDQKIiI%2BXZ3d4eHd%2Fd4dnd3B4CHg%3D"
    out = sanitizer().encoded(raw, plus_is_space=True)
    assert out != raw
    assert [c for c in unquote(out) if not c.isalnum()] == [
        c for c in unquote(raw) if not c.isalnum()
    ]
    assert "%2B" in out
    assert "%2F" in out


def test_plain_words_and_dates_are_kept() -> None:
    assert sanitizer().text("2026-11-02T10:15:30.123Z") == "2026-11-02T10:15:30.123Z"
    assert sanitizer().text("select the camera make") == "select the camera make"


def test_request_drops_identity_headers_and_unmatched_cookies() -> None:
    s = sanitizer()
    req = {
        "method": "GET",
        "uri": f"/api/assets/{UUID}/thumbnail?c=abc",
        "headers": [
            {"name": "Host", "value": "photos.acme-home.net"},
            {"name": "X-Forwarded-For", "value": "203.0.113.77"},
            {"name": "Cookie", "value": f"session={TOKEN}; theme=dark"},
            {"name": "Referer", "value": "https://photos.acme-home.net/search?q=1"},
        ],
    }
    out = s.request(req, {("REQUEST_COOKIES", "theme"), ("ARGS", "c")})
    names = [h["name"] for h in out["headers"]]
    assert "X-Forwarded-For" not in names
    cookie = next(h["value"] for h in out["headers"] if h["name"] == "Cookie")
    assert cookie == "theme=dark"
    assert {"name": "Host", "value": "photos.site1.example"} in out["headers"]
    referer = next(h["value"] for h in out["headers"] if h["name"] == "Referer")
    assert referer == "https://photos.site1.example/search?q=1"
    doc = json.dumps(out)
    sensitive = s.replaced | set(s.hosts)
    assert leaks(doc, sensitive, s.brands) == []
    assert TOKEN in s.replaced


def test_leak_check_finds_originals_and_brands() -> None:
    assert leaks('{"v": "x-ACME-HOME-y"}', set(), frozenset({"acme-home"})) == ["acme-home"]
    assert leaks('{"v": "SeCrEt-value"}', {"secret-value"}, frozenset()) == ["secret-value"]


def test_public_hosts_are_not_rewritten_as_tokens() -> None:
    s = Sanitizer(key=KEY, hosts={"photos.acme-home.net": "photos.site55.example"})
    out = s.text("https://photos.acme-home.net/a")
    assert out == "https://photos.site55.example/a"
    assert "photos.site55.example" not in s.replaced


def test_url_segments_are_replaced_like_path_segments() -> None:
    s = sanitizer()
    slug = "team-project-alpha-2025"
    path = s.path(f"/p/{slug}/view")
    referer = s.text(f"https://photos.acme-home.net/p/{slug}/view/x")
    assert slug not in path
    assert slug not in referer
    assert path.split("/")[2] == referer.split("/")[4]


def test_free_text_and_personal_arguments_are_scrambled() -> None:
    s = sanitizer()
    q = s.query("name=Jane+Roe&message=Hello+there%2C+friend&lang=es&q=a+b", frozenset({"q"}))
    assert "Jane" not in q
    assert "Roe" not in q
    assert "Hello" not in q
    assert "lang=es" in q
    assert "q=a+b" in q
    assert "%2C" in q
    assert len(q.split("&")[0]) == len("name=Jane+Roe")


def test_user_agent_versions_are_kept() -> None:
    ua = "SparkyFitness/51 CFNetwork/3896.200.61 Darwin/27.2.0"
    req = {"method": "GET", "uri": "/", "headers": [{"name": "User-Agent", "value": ua}]}
    assert sanitizer().request(req, set())["headers"][0]["value"] == ua


def test_third_party_hosts_in_urls_are_replaced() -> None:
    s = sanitizer()
    out = s.text("https://evil-shop.test/.git/config and http://user@other.org:8080/x")
    assert "evil-shop" not in out
    assert "other.org" not in out
    assert out.startswith("https://site-")
    assert ".example/.git/config" in out
    assert s.text("https://photos.acme-home.net/a") == "https://photos.site1.example/a"


def test_project_host_labels_are_not_kept(tmp_path: Path) -> None:
    hosts = load_hosts(
        tmp_path, {"photos.acme-home.net", "moonshot.acme-home.net", "acme-home.net"}
    )
    assert hosts["photos.acme-home.net"]["public"] == "photos.site1.example"
    assert hosts["moonshot.acme-home.net"]["public"] == "app1.site1.example"
    assert hosts["acme-home.net"]["public"] == "www.site1.example"
    assert brand_words(hosts, ["Jane"]) == frozenset({"acme-home", "moonshot", "jane"})


def test_only_safe_or_matched_headers_are_kept() -> None:
    req = {
        "method": "GET",
        "uri": "/",
        "headers": [
            {"name": "X-Api-Key", "value": "k"},
            {"name": "X-Custom", "value": "a"},
            {"name": "Accept", "value": "*/*"},
        ],
    }
    out = sanitizer().request(req, {("REQUEST_HEADERS", "x-custom")})
    assert [h["name"] for h in out["headers"]] == ["X-Custom", "Accept"]


def test_referer_query_follows_argument_rules() -> None:
    s = sanitizer()
    req = {
        "method": "GET",
        "uri": "/",
        "headers": [{"name": "Referer", "value": "https://photos.acme-home.net/s?name=Jane+Roe"}],
    }
    referer = s.request(req, set())["headers"][0]["value"]
    assert referer.startswith("https://photos.site1.example/s?name=")
    assert "Jane" not in referer


def test_bodies_are_sanitized_by_content_type() -> None:
    s = sanitizer()
    form = s.body(
        "email=jane%40corp.test&plan=trial&note=call+me+back",
        "application/x-www-form-urlencoded",
        set(),
    )
    assert "jane" not in form
    assert "plan=trial" in form
    assert "call" not in form
    doc = json.loads(
        s.body(
            '{"user": {"name": "Jane Roe"}, "q": "a b", "n": 3}',
            "application/json",
            {("ARGS", "json.q")},
        )
    )
    assert "Jane" not in doc["user"]["name"]
    assert doc["q"] == "a b"
    assert doc["n"] == 3
    assert "secret" not in s.body("secret plain text", "text/plain", set())


def test_short_originals_match_whole_words_only() -> None:
    assert leaks('{"v": "hi Jane"}', {"Jane"}, frozenset()) == ["Jane"]
    assert leaks('{"v": "janet"}', {"Jane"}, frozenset()) == []


def test_json_keys_numbers_and_arrays_under_personal_keys() -> None:
    s = sanitizer()
    body = json.dumps(
        {
            "emails": ["jane"],
            "phone": 59899123456,
            "address": {"lines": ["Roe"]},
            "u_jane.doe@corp.test": 1,
            "count": 3,
            "order": 12345678,
        }
    )
    doc = json.loads(s.body(body, "application/json", set()))
    assert doc["emails"] != ["jane"]
    assert doc["phone"] != 59899123456
    assert len(str(doc["phone"])) == len("59899123456")
    assert doc["address"]["lines"] != ["Roe"]
    assert not any("jane.doe" in k for k in doc)
    assert doc["count"] == 3
    assert doc["order"] != 12345678


def test_spanish_contact_fields_are_scrambled_even_when_matched() -> None:
    q = sanitizer().query("mensaje=Hola+Juan&empresa=Acme", frozenset({"mensaje"}))
    assert "Hola" not in q
    assert "Juan" not in q
    assert "Acme" not in q


def test_cdn_headers_are_dropped_unless_matched() -> None:
    s = sanitizer()
    req = {
        "method": "GET",
        "uri": "/",
        "headers": [
            {"name": "cf-visitor", "value": '{"scheme":"https"}'},
            {"name": "cdn-loop", "value": "cloudflare; loops=1"},
            {"name": "accept", "value": "*/*"},
        ],
    }
    names = [h["name"] for h in s.request(req, set())["headers"]]
    assert names == ["accept"]
    kept = s.request(req, {("REQUEST_HEADERS", "cf-visitor")})["headers"]
    assert "cf-visitor" in [h["name"] for h in kept]
