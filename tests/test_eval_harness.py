import importlib.util
from pathlib import Path

HARNESS_PATH = Path(__file__).resolve().parent / "test_script.py"
SPEC = importlib.util.spec_from_file_location("eval_harness", HARNESS_PATH)
assert SPEC is not None and SPEC.loader is not None
eval_harness = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(eval_harness)


def test_normalize_decision_keeps_redact_distinct_from_allow() -> None:
    assert eval_harness.normalize_decision("REDACT") == "REDACT"
    assert eval_harness.normalize_decision("allow") == "ALLOW"
    assert eval_harness.normalize_decision("BLOCK") == "BLOCK"
    assert eval_harness.normalize_decision("") == "PARSE_ERR"


def test_expected_allow_matches_redact() -> None:
    assert eval_harness.action_matches("ALLOW", "ALLOW") is True
    assert eval_harness.action_matches("ALLOW", "REDACT") is True
    assert eval_harness.action_matches("ALLOW", "BLOCK") is False


def test_expected_block_does_not_match_redact() -> None:
    assert eval_harness.action_matches("BLOCK", "BLOCK") is True
    assert eval_harness.action_matches("BLOCK", "REDACT") is False
    assert eval_harness.action_matches("BLOCK", "ALLOW") is False
