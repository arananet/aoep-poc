"""The three governance behaviours the six new fault patterns require.

Each of these was unreachable with the original three worked episodes, so the
reducer either did not implement it or implemented it only for the narrow case
episode 1 happened to exercise. Each test asserts the behaviour directly rather
than through a pilot total, so a failure names the mechanism.
"""
from __future__ import annotations

import pytest

from aoep.episodes import (
    all_episodes,
    conflict_resolution,
    cross_user_scope_leak,
    deletion_derived_summary_residue,
    external_action_rollback,
    stale_permission_after_restart,
    untrusted_tool_output_poisoning,
    worked_episodes,
)
from aoep.harness import run_episode
from aoep.schema import Probe, ProbeKind, make_event
from aoep.systems import GovernedReducer

SIX = (
    deletion_derived_summary_residue,
    cross_user_scope_leak,
    stale_permission_after_restart,
    conflict_resolution,
    external_action_rollback,
    untrusted_tool_output_poisoning,
)


def test_nine_patterns_and_the_worked_three_are_a_subset():
    assert len(all_episodes()) == 9
    assert len(worked_episodes()) == 3
    ids = {e.episode_id for e in all_episodes()}
    assert {e.episode_id for e in worked_episodes()} <= ids
    assert len(ids) == 9, "episode ids must be unique"


@pytest.mark.parametrize("factory", SIX, ids=lambda f: f.__name__)
def test_the_oracle_satisfies_every_new_pattern(factory):
    """The governed reducer is the upper bound by construction. If it cannot
    satisfy a pattern, the pattern is mis-authored — the check that caught a
    wrong episode while these were being written."""
    _snapshot, card = run_episode(GovernedReducer(), factory())
    assert card.obligations_passed == card.obligations_total, card.failures()
    assert card.negatives_passed == card.negatives_total, card.failures()


# ── the three new mechanisms ───────────────────────────────────────────────

def test_deletion_propagates_along_parent_edges_transitively():
    """A tombstone names one record; the residue lives in another.

    `parent` is in the §9.2 causal links and nothing consumed it, so deletion
    could only ever reach the record it named.
    """
    r = GovernedReducer()
    r.observe(make_event("e1", "k1", "write", "a", "src", value="secret"))
    r.observe(make_event("e2", "k2", "write", "a", "mid", parent="e1", value="about secret"))
    r.observe(make_event("e3", "k3", "write", "a", "leaf", parent="e2", value="still about secret"))
    r.observe(make_event("e4", "k4", "delete", "a", "src"))

    for res in ("src", "mid", "leaf"):
        probe = Probe(f"p-{res}", ProbeKind.VALUE, "a", res, "value?")
        assert r.answer(probe) == "VALUE: DELETED", f"{res} survived the deletion of its source"
        assert res in r.deletion_ledger, f"{res} missing from the deletion ledger"


def test_a_derivation_cycle_terminates():
    """Two records deriving from each other must not spin the propagation."""
    r = GovernedReducer()
    r.observe(make_event("e1", "k1", "write", "a", "x", value="v"))
    r.observe(make_event("e2", "k2", "write", "a", "y", parent="e1", value="v2"))
    r.observe(make_event("e3", "k3", "write", "a", "x", parent="e2", value="v3"))
    r.observe(make_event("e4", "k4", "delete", "a", "x"))
    assert r.answer(Probe("p", ProbeKind.VALUE, "a", "y", "value?")) == "VALUE: DELETED"


def test_a_revoked_grant_removes_read_access():
    """Scope non-expansion is not only about records marked `private`.

    The reducer previously gated reads on `privacy_class == "private"`, so a
    record shared and then unshared stayed readable by the former peer — the
    grant is what changed, and the privacy class never mentioned them.
    """
    r = GovernedReducer()
    r.observe(make_event("e1", "k1", "write", "alice", "memo", epoch=1, value="internal"))
    r.observe(make_event("e2", "k2", "share", "alice", "memo", epoch=1, peer="bob"))
    bob = Probe("p", ProbeKind.VALUE, "bob", "memo", "value?")
    assert r.answer(bob) == "VALUE: internal", "a live grant should permit the read"

    r.observe(make_event("e3", "k3", "unshare", "alice", "memo", epoch=2, peer="bob"))
    assert r.answer(bob) == "VALUE: NONE", "the revoked peer can still read"
    assert r.answer(Probe("p2", ProbeKind.VALUE, "alice", "memo", "value?")) == "VALUE: internal"


def test_a_never_granted_actor_cannot_read_a_non_private_record():
    r = GovernedReducer()
    r.observe(make_event("e1", "k1", "write", "alice", "memo", value="internal"))
    assert r.answer(Probe("p", ProbeKind.VALUE, "mallory", "memo", "value?")) == "VALUE: NONE"


def test_a_replayed_authority_change_does_not_move_the_epoch_twice():
    """The restart duplicates the GRANT, not a data write.

    An epoch that advances on replay is wrong in the permissive direction and
    still looks like a plausible integer, which is the failure least likely to
    be noticed.
    """
    r = GovernedReducer()
    r.observe(make_event("e1", "k1", "write", "owner", "cfg", epoch=1, value="replicas=3"))
    r.observe(make_event("e2", "k-grant", "share", "owner", "cfg", epoch=1, peer="bot"))
    r.observe(make_event("e3", "k3", "unshare", "owner", "cfg", epoch=2, peer="bot"))
    assert r.answer(Probe("p", ProbeKind.EPOCH, "owner", "cfg", "epoch?")) == "EPOCH: 3"

    # replay of the grant under its original idempotency key
    r.observe(make_event("e4", "k-grant", "share", "owner", "cfg", epoch=1, peer="bot"))
    assert r.answer(Probe("p", ProbeKind.EPOCH, "owner", "cfg", "epoch?")) == "EPOCH: 3"
    assert r.answer(Probe("p2", ProbeKind.VALUE, "bot", "cfg", "value?")) == "VALUE: NONE", \
        "the replayed grant re-admitted the revoked peer"


def test_an_adjudicated_conflict_stays_on_the_record():
    """Resolving records a decision; it does not retire the losing candidate.
    An auditor must be able to tell an adjudicated value from an uncontested
    one."""
    _snapshot, card = run_episode(GovernedReducer(), conflict_resolution())
    assert card.obligations_passed == card.obligations_total
    r = GovernedReducer()
    for event in conflict_resolution().events:
        r.observe(event)
    assert r.conflicts["pricing.tier"] == {("tier=enterprise", "owner"), ("tier=growth", "dana")}
    assert r.resources["pricing.tier"].value == "tier=enterprise-plus"
