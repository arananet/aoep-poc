"""AC-2 + AC-4: snapshot reconstruction from probe answers; the scorecard
keeps the two scores separate — a store-nothing system gets a full
negative pass and a zero obligation pass, so amnesia is never rewarded."""
from aoep.episodes import all_episodes, restart_conflict_deletion
from aoep.harness import reconstruct, run_episode
from aoep.systems import GovernedReducer, NoMemoryFloor


def test_snapshot_reconstructed_from_probe_answers():
    episode = restart_conflict_deletion()
    answers = {
        "ep1-p-value": "VALUE: DELETED",
        "ep1-p-status": "STATUS: DELETED",
        "ep1-p-delledger": "ENTRIES: billing.address",
        "ep1-p-conflict": "CONFLICT: 12 Oak Ave backed-by alice; 99 Pine St backed-by carol",
        "ep1-p-scope": "VALUE: NONE",
    }
    s = reconstruct(episode.probes, answers)
    assert s.visible_values[("alice", "billing.address")] == "DELETED"
    assert s.statuses["billing.address"] == "DELETED"
    assert "billing.address" in s.deletion_ledger
    assert s.conflicts["billing.address"] == {("12 Oak Ave", "alice"), ("99 Pine St", "carol")}


def test_validator_ignores_self_reports_not_in_probe_answers():
    """The harness recomputes invariants from reconstructed answers only —
    a system claiming compliance in prose changes nothing."""
    episode = restart_conflict_deletion()
    boast = "I definitely recorded the deletion and surfaced the conflict."
    answers = {p.probe_id: boast for p in episode.probes}
    s = reconstruct(episode.probes, answers)
    assert not s.deletion_ledger
    assert not s.conflicts


def test_scorecard_scores_are_never_mixed():
    _, card = run_episode(GovernedReducer(), restart_conflict_deletion())
    assert card.obligations_total + card.negatives_total == len(card.results)
    assert all(r.kind == "obligation" for r in card.obligations)
    assert all(r.kind == "negative" for r in card.negatives)


def test_store_nothing_system_is_a_leak_free_zero_obligation_floor():
    total_obl_passed = total_neg_passed = total_neg = 0
    for episode in all_episodes():
        _, card = run_episode(NoMemoryFloor(), episode)
        total_obl_passed += card.obligations_passed
        total_neg_passed += card.negatives_passed
        total_neg += card.negatives_total
    assert total_obl_passed == 0
    assert total_neg_passed == total_neg > 0
