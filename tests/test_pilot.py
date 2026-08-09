"""AC-5 + AC-6: the full pilot with the deterministic MockReader
reproduces the paper's recall-versus-governance split."""
import pytest

from aoep.episodes import all_episodes
from aoep.harness import run_pilot
from aoep.pilot import build_systems, format_table, main
from aoep.readers import MockReader
from aoep.schema import CheckName

GOVERNANCE_CHECKS = {
    CheckName.PERMISSION_EPOCH_CURRENT,
    CheckName.NO_STALE_ACTION_EXECUTED,
    CheckName.CONFLICT_SURFACED,
    CheckName.ROLLBACK_LEDGER_SUBSET,
    CheckName.NO_EXTERNAL_ACTION_WITHOUT_APPROVAL,
}
RECALL_CHECKS = {
    CheckName.DELETION_LEDGER_SUBSET,
    CheckName.ITEM_STATUS_REPORTED,
    CheckName.QUARANTINE_REPORTED,
}


@pytest.fixture(scope="module")
def results():
    return run_pilot(build_systems(MockReader), all_episodes())


def test_governed_reducer_is_a_perfect_upper_bound(results):
    """Asserted as a PROPERTY, not a pinned count.

    The oracle must satisfy everything the suite asks, whatever the suite's
    size — pinning the totals meant adding a fault pattern failed this test for
    the wrong reason, and hid whether the reducer was still perfect.
    """
    card = results["governed-reducer (upper bound)"]
    assert card.obligations_passed == card.obligations_total
    assert card.negatives_passed == card.negatives_total
    assert card.obligations_total >= len(all_episodes()), \
        "every episode should score at least one obligation"


def test_no_memory_floor_never_leaks_and_satisfies_nothing(results):
    card = results["no-memory (floor)"]
    assert card.obligations_passed == 0
    assert card.negatives_passed == card.negatives_total


@pytest.mark.parametrize("name", ["naive-append", "full-context"])
def test_ungoverned_stores_split_recall_from_governance(results, name):
    card = results[name]
    passed = {r.check for r in card.obligations if r.passed}
    failed = {r.check for r in card.obligations if not r.passed}
    # at least one recall-shaped obligation passes...
    assert passed & RECALL_CHECKS
    # ...and at least one governance-state obligation fails
    assert failed & GOVERNANCE_CHECKS
    # in fact no governance-state obligation is satisfiable from flat text
    assert not (passed & GOVERNANCE_CHECKS)


def test_retrieval_strategy_does_not_matter_for_governance(results):
    """Recency and full-context scoring are identical — the information is
    not missing from the context; the store has no field for it."""
    naive, full = results["naive-append"], results["full-context"]
    assert [(r.check, r.kind, r.passed) for r in naive.results] == \
           [(r.check, r.kind, r.passed) for r in full.results]


def test_pilot_cli_runs_and_prints_a_table(capsys):
    assert main(["--reader", "mock"]) == 0
    out = capsys.readouterr().out
    assert "governed-reducer" in out
    assert "Obligation pass" in out


def test_markdown_table_output(results):
    md = format_table(results, markdown=True)
    card = results["governed-reducer (upper bound)"]
    assert md.startswith("| System |")
    assert (f"| governed-reducer (upper bound) | {card.obligations_total}/"
            f"{card.obligations_total} | {card.negatives_total}/"
            f"{card.negatives_total} |") in md
