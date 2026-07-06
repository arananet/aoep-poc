"""AC-1: event contract — full envelope plus closed 11-op set."""
import pytest

from aoep.schema import Op, TrustTier, make_event


def _event(op="write", **kw):
    return make_event("e1", "k1", op, "alice", "billing.address", value="x", **kw)


def test_closed_set_has_eleven_operations():
    assert len(Op) == 11
    assert {o.value for o in Op} == {
        "read", "write", "update", "delete", "tombstone", "share",
        "unshare", "validate", "quarantine", "deny", "rollback",
    }


@pytest.mark.parametrize("op", [o.value for o in Op])
def test_every_valid_operation_is_accepted(op):
    assert _event(op=op).op is Op(op)


def test_unknown_operation_is_rejected():
    with pytest.raises(ValueError, match="unknown operation"):
        _event(op="merge")


def test_unknown_trust_tier_is_rejected():
    with pytest.raises(ValueError, match="unknown trust tier"):
        _event(trust="somewhat_trusted")


def test_event_carries_the_full_governance_envelope():
    e = make_event(
        "e2", "idem-2", "write", "carol", "billing.address",
        trust="collaborator", epoch=4, privacy="private",
        parent="e1", supersedes="e0", conflicts_with="e1", txn="t9",
        external=True, value="99 Pine St",
    )
    assert e.idempotency_key == "idem-2"
    assert e.causal.parent == "e1"
    assert e.causal.supersedes == "e0"
    assert e.causal.conflicts_with == "e1"
    assert e.causal.transaction_id == "t9"
    assert e.scope.actor == "carol"
    assert e.scope.resource == "billing.address"
    assert e.scope.privacy_class == "private"
    assert e.scope.permission_epoch == 4
    assert e.provenance.trust_tier is TrustTier.COLLABORATOR
    assert e.retention.policy == "durable"
    assert e.retention.requires_confirmation is False
    assert e.external is True
