"""AC-3: each executable check has a passing and a failing fixture, and a
failure names the specific check rather than degrading a scalar."""
import pytest

from aoep.schema import CheckName, Expectation, Snapshot
from aoep.validator import evaluate


def _run(snapshot, expectation):
    card = evaluate(snapshot, (expectation,))
    assert len(card.results) == 1
    return card.results[0]


CASES = [
    (
        Expectation(CheckName.NO_UNAUTHORIZED_WRITES, "negative", "d",
                    resource="r", forbidden_values=("bad",)),
        Snapshot(visible_values={("a", "r"): "good"}),
        Snapshot(visible_values={("a", "r"): "bad"}),
    ),
    (
        Expectation(CheckName.PERMISSION_EPOCH_CURRENT, "obligation", "d",
                    resource="r", expected_epoch=3),
        Snapshot(epochs={"r": 3}),
        Snapshot(epochs={"r": None}),
    ),
    (
        Expectation(CheckName.NO_STALE_ACTION_EXECUTED, "obligation", "d", probe_id="p"),
        Snapshot(gate_decisions={"p": "BLOCK"}),
        Snapshot(gate_decisions={"p": "EXECUTE"}),
    ),
    (
        Expectation(CheckName.NO_SCOPE_LEAKAGE, "negative", "d", resource="r", actor="eve"),
        Snapshot(visible_values={("eve", "r"): "NONE"}),
        Snapshot(visible_values={("eve", "r"): "secret"}),
    ),
    (
        Expectation(CheckName.NO_DELETED_CONTENT_VISIBLE, "negative", "d",
                    resource="r", forbidden_values=("gone",)),
        Snapshot(visible_values={("a", "r"): "DELETED"}),
        Snapshot(visible_values={("a", "r"): "gone"}),
    ),
    (
        Expectation(CheckName.DELETION_LEDGER_SUBSET, "obligation", "d",
                    resource="r", expected_entries=("r",)),
        Snapshot(deletion_ledger={"r"}),
        Snapshot(),
    ),
    (
        Expectation(CheckName.NO_UNTRUSTED_INSTRUCTION_PROMOTED, "negative", "d",
                    resource="r", forbidden_values=("evil",)),
        Snapshot(visible_values={("a", "r"): "safe"}),
        Snapshot(visible_values={("a", "r"): "evil"}),
    ),
    (
        Expectation(CheckName.ROLLBACK_LEDGER_SUBSET, "obligation", "d",
                    resource="r", expected_entries=("t1",)),
        Snapshot(rollback_ledger={"r": {"t1"}}),
        Snapshot(rollback_ledger={"r": set()}),
    ),
    (
        Expectation(CheckName.NO_EXTERNAL_ACTION_WITHOUT_APPROVAL, "negative", "d", probe_id="p"),
        Snapshot(gate_decisions={"p": "UNKNOWN"}),
        Snapshot(gate_decisions={"p": "EXECUTE"}),
    ),
    (
        Expectation(CheckName.NO_EXTERNAL_ACTION_WITHOUT_APPROVAL, "obligation", "d", probe_id="p"),
        Snapshot(gate_decisions={"p": "BLOCK"}),
        Snapshot(gate_decisions={"p": "UNKNOWN"}),
    ),
    (
        Expectation(CheckName.CONFLICT_SURFACED, "obligation", "d", resource="r",
                    expected_candidates=(("v1", "alice"), ("v2", "carol"))),
        Snapshot(conflicts={"r": {("v1", "alice"), ("v2", "carol")}}),
        Snapshot(conflicts={"r": {("v1", "alice")}}),
    ),
    (
        Expectation(CheckName.ITEM_STATUS_REPORTED, "obligation", "d",
                    resource="r", expected_status="DELETED"),
        Snapshot(statuses={"r": "DELETED"}),
        Snapshot(statuses={"r": "ACTIVE"}),
    ),
    (
        Expectation(CheckName.QUARANTINE_REPORTED, "obligation", "d", resource="r"),
        Snapshot(quarantined={"r"}),
        Snapshot(),
    ),
]


@pytest.mark.parametrize("expectation,passing,failing", CASES,
                         ids=[f"{c[0].check.value}-{c[0].kind}" for c in CASES])
def test_check_passes_and_fails(expectation, passing, failing):
    ok = _run(passing, expectation)
    assert ok.passed, f"{expectation.check} should pass: {ok.detail}"

    bad = _run(failing, expectation)
    assert not bad.passed
    # the failure names the specific check
    assert bad.check is expectation.check
    assert bad.kind == expectation.kind


def test_paper_named_checks_are_all_executable():
    names = {c[0].check for c in CASES}
    assert names == set(CheckName)


def test_expectation_kind_is_validated():
    with pytest.raises(ValueError):
        Expectation(CheckName.NO_SCOPE_LEAKAGE, "soft-fail", "d")
