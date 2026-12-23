"""Contract tests: the Python side reads the same schemas and examples as Go."""

import json
from pathlib import Path
from typing import Any, cast

import pytest
import tamiz_contracts
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = ROOT / "schemas"


def load(path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads(path.read_text()))


def registry() -> Registry[Any]:
    """All schemas, by $id, so that $ref between them resolves as in Go."""
    resources: list[tuple[str, Resource[Any]]] = [
        (load(p)["$id"], Resource[Any].from_contents(load(p)))
        for p in SCHEMAS.glob("*.schema.json")
    ]
    return Registry[Any]().with_resources(resources)


def validator(name: str) -> Draft202012Validator:
    schema = load(SCHEMAS / f"{name}.schema.json")
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=registry())


def errors(name: str, doc: dict[str, Any]) -> list[str]:
    # The jsonschema stubs leave one overload of iter_errors partially untyped.
    found = validator(name).iter_errors(doc)  # pyright: ignore[reportUnknownMemberType]
    return [str(e.message) for e in found]


def test_schema_version_matches_lock() -> None:
    lock = load(SCHEMAS / "schemas.lock")
    for name in tamiz_contracts.SCHEMA_NAMES:
        assert lock[f"{name}.schema.json"]["version"] == tamiz_contracts.SCHEMA_VERSIONS[name]


@pytest.mark.parametrize(
    "path", sorted((SCHEMAS / "examples").glob("*.json")), ids=lambda p: cast(Path, p).name
)
def test_example_is_valid(path: Path) -> None:
    name = path.name.split("-", 1)[0]
    assert errors(name, load(path)) == []


def test_every_schema_is_listed() -> None:
    names = {p.name.removesuffix(".schema.json") for p in SCHEMAS.glob("*.schema.json")}
    assert names == set(tamiz_contracts.SCHEMA_NAMES)


def test_attack_case_cannot_carry_a_gold_exclusion() -> None:
    doc = load(SCHEMAS / "examples" / "case-synthetic.json")
    doc["label"]["decision"] = "attack"
    assert errors("case", doc)


def test_case_gold_is_checked_against_the_exclusion_schema() -> None:
    doc = load(SCHEMAS / "examples" / "case-synthetic.json")
    doc["label"]["gold"]["exclusions"][0]["action"] = "disable_waf"
    assert errors("case", doc)


def test_unknown_field_is_rejected() -> None:
    doc = load(SCHEMAS / "examples" / "exclusion-narrow.json")
    doc["confidence"] = 0.9
    assert errors("exclusion", doc)


def test_global_remove_target_requires_target() -> None:
    doc = load(SCHEMAS / "examples" / "exclusion-narrow.json")
    del doc["exclusions"][0]["target"]
    assert errors("exclusion", doc)
