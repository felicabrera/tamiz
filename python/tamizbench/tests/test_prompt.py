"""The Go CLI builds the same prompt. Both implementations are checked against
internal/analyze/testdata/prompt.txt."""

import json
from pathlib import Path

from tamizbench.prompt import PROMPT_VERSION, case_prompt, system_prompt

ROOT = Path(__file__).parents[3]
DATA = ROOT / "internal/analyze/testdata"


def test_prompt_matches_the_shared_file() -> None:
    raw = (DATA / "event.json").read_text()
    for name, text in (
        ("HEADER", "h\u00e9" * 600),
        ("BODY", "b\u00f3" * 2100),
        ("VALUE", "v" * 301),
    ):
        raw = raw.replace(f"LONG_{name}", text)
    schema = json.loads((ROOT / "schemas/exclusion.schema.json").read_text())
    got = "\n".join(
        [
            PROMPT_VERSION,
            system_prompt(schema),
            case_prompt([json.loads(raw)], "modsec3/crs-4.25.2/pl2", "3.0.18"),
        ]
    )
    assert got == (DATA / "prompt.txt").read_text()
