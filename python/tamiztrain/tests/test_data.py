import json
from pathlib import Path
from random import Random
from typing import Any

import pytest
from tamiztrain.data import convert, in_schema_order
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace

SCHEMA: dict[str, Any] = json.loads(
    (Path(__file__).parents[3] / "schemas" / "exclusion.schema.json").read_text()
)


def example(decision: str, body: str = "a=1") -> dict[str, Any]:
    return {
        "target": "coraza/crs-4.25.2/pl1",
        "events": [
            {
                "request": {"method": "POST", "uri": "/x", "headers": [], "body": body},
                "response": {"status": 403},
                "matches": [{"rule_id": 942100, "msg": "SQL Injection", "target": "ARGS:a"}],
            }
        ],
        "answer": {"schema_version": "0.1.0", "decision": decision, "exclusions": []},
        "provenance": {"engine_version": "3.8.2"},
    }


def test_attacks_are_capped_and_long_examples_left_out() -> None:
    pool = [example("false_positive") for _ in range(6)] + [example("attack") for _ in range(20)]
    pool.append(example("false_positive", "a=" + "x" * 5000))
    rows, stats = convert(pool, "SYS", SCHEMA, len, 2000, 0.4, Random(1))
    assert stats["too long"] == 1
    assert stats["false_positive"] == 6
    assert stats["attack"] == 4
    assert len(rows) == 10


def test_answer_is_the_last_message_and_valid_json() -> None:
    rows, _ = convert([example("false_positive")], "SYS", SCHEMA, len, 2000, 0.4, Random(1))
    msgs = rows[0]["messages"]
    assert [m["role"] for m in msgs] == ["system", "user", "assistant"]
    assert msgs[0] == {"role": "system", "content": "SYS"}
    assert "942100" in msgs[1]["content"]
    assert json.loads(msgs[2]["content"])["decision"] == "false_positive"


def test_tokenizer_api_that_the_command_uses() -> None:
    t = Tokenizer(WordLevel({"a": 0, "b": 1}, unk_token="a"))
    t.pre_tokenizer = Whitespace()
    assert len(t.encode("a b a", add_special_tokens=False).ids) == 3


def test_answers_follow_the_order_of_the_schema() -> None:
    exclusion = {
        "justification": "j",
        "scope": {"host": "h", "path": {"value": "/x", "match": "exact"}},
        "target": {"key": "a", "collection": "ARGS"},
        "action": "remove_target",
        "rule_ids": [942100],
    }
    answer = {"exclusions": [exclusion], "decision": "false_positive"}
    got = in_schema_order(answer, SCHEMA, SCHEMA)
    assert got == answer
    assert list(got) == ["decision", "exclusions"]
    first = got["exclusions"][0]
    assert list(first) == ["rule_ids", "action", "target", "scope", "justification"]
    assert list(first["scope"]) == ["path", "host"]
    assert list(first["scope"]["path"]) == ["match", "value"]
    assert list(first["target"]) == ["collection", "key"]


def test_an_answer_outside_the_schema_is_an_error() -> None:
    with pytest.raises(ValueError, match="note"):
        in_schema_order({"note": "x"}, SCHEMA, SCHEMA)
