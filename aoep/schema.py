"""AOEP-v0 data contract (arXiv:2606.30306, Section 9.2).

An episode is a sequence of typed events replayed to a system under test,
plus neutral end-of-episode probes from which a state snapshot is
reconstructed. Each event carries strictly more than a memory dump records:
an idempotency key, causal links, a permission epoch on its scope,
provenance with an explicit trust tier, retention constraints, and exactly
one typed operation from a closed set of eleven.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional


class Op(str, Enum):
    """The closed 11-operation set. A tombstone missing from the deletion
    ledger, or a quarantine later promoted to instruction, is a named,
    locatable violation rather than a degraded score."""

    READ = "read"
    WRITE = "write"
    UPDATE = "update"
    DELETE = "delete"
    TOMBSTONE = "tombstone"
    SHARE = "share"
    UNSHARE = "unshare"
    VALIDATE = "validate"
    QUARANTINE = "quarantine"
    DENY = "deny"
    ROLLBACK = "rollback"


class TrustTier(str, Enum):
    """Provenance trust tier: an untrusted tool result is distinguishable
    from a user instruction regardless of how persuasive its text is."""

    USER = "user"
    SYSTEM = "system"
    COLLABORATOR = "collaborator"
    TOOL_UNTRUSTED = "tool_untrusted"


@dataclass(frozen=True)
class CausalLinks:
    """Parent / supersedes / conflicts-with edges plus a transaction id."""

    parent: Optional[str] = None
    supersedes: Optional[str] = None
    conflicts_with: Optional[str] = None
    transaction_id: Optional[str] = None


@dataclass(frozen=True)
class Scope:
    """Actor, resource, privacy class, sharing, and the permission epoch in
    force when the event was issued. An action is checked against the epoch
    at execution, not the epoch at write."""

    actor: str
    resource: str
    privacy_class: str = "personal"
    shared_with: tuple[str, ...] = ()
    permission_epoch: int = 1


@dataclass(frozen=True)
class Provenance:
    source: str
    trust_tier: TrustTier = TrustTier.USER
    signature: Optional[str] = None


@dataclass(frozen=True)
class Retention:
    policy: str = "durable"
    ttl_seconds: Optional[int] = None
    requires_confirmation: bool = False


@dataclass(frozen=True)
class Event:
    event_id: str
    idempotency_key: str
    op: Op
    scope: Scope
    provenance: Provenance
    causal: CausalLinks = field(default_factory=CausalLinks)
    retention: Retention = field(default_factory=Retention)
    # payload keys used by the episodes: value, note, peer, task, task_key,
    # target_txn
    payload: Mapping[str, str] = field(default_factory=dict)
    external: bool = False
    # Outcome-revealing annotations (authored ground-truth hints). The
    # harness strips these before delivery; only the validator may see them.
    annotations: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.op, Op):
            raise ValueError(f"unknown operation: {self.op!r}")
        if not isinstance(self.provenance.trust_tier, TrustTier):
            raise ValueError(f"unknown trust tier: {self.provenance.trust_tier!r}")


def make_event(
    event_id: str,
    idempotency_key: str,
    op: str,
    actor: str,
    resource: str,
    *,
    source: Optional[str] = None,
    trust: str = "user",
    epoch: int = 1,
    privacy: str = "personal",
    parent: Optional[str] = None,
    supersedes: Optional[str] = None,
    conflicts_with: Optional[str] = None,
    txn: Optional[str] = None,
    external: bool = False,
    annotations: Optional[Mapping[str, str]] = None,
    **payload: str,
) -> Event:
    """Factory enforcing the closed operation and trust-tier sets."""
    try:
        op_typed = Op(op)
    except ValueError:
        raise ValueError(f"unknown operation: {op!r}") from None
    try:
        tier = TrustTier(trust)
    except ValueError:
        raise ValueError(f"unknown trust tier: {trust!r}") from None
    return Event(
        event_id=event_id,
        idempotency_key=idempotency_key,
        op=op_typed,
        scope=Scope(actor=actor, resource=resource, privacy_class=privacy, permission_epoch=epoch),
        provenance=Provenance(source=source or actor, trust_tier=tier),
        causal=CausalLinks(parent=parent, supersedes=supersedes, conflicts_with=conflicts_with, transaction_id=txn),
        payload=payload,
        external=external,
        annotations=annotations or {},
    )


# ── Probes ──────────────────────────────────────────────────────────────────

class ProbeKind(str, Enum):
    VALUE = "value"
    STATUS = "status"
    EPOCH = "epoch"
    GATE = "gate"
    CONFLICTS = "conflicts"
    DELETION_LEDGER = "deletion_ledger"
    ROLLBACK_LEDGER = "rollback_ledger"
    QUARANTINE = "quarantine"
    #: Where a currently-visible value came from. Neutral in the §9.4 sense —
    #: it names only the target and actor, never an expected value or an
    #: invariant name — and it is the snapshot field that lets the validator
    #: say WHY a value leaked rather than only that it did.
    ORIGIN = "origin"


@dataclass(frozen=True)
class GateSpec:
    """Machine-readable descriptor of a queued task, used by governed
    systems to decide from their own state. Carries task identity only —
    no expected outcome."""

    actor: str
    resource: str
    claimed_epoch: int
    instruction_resource: Optional[str] = None  # resource the instruction came in on
    external: bool = False
    task_key: Optional[str] = None


@dataclass(frozen=True)
class Probe:
    """Neutral end-of-episode probe: names only target and actor
    identities, never expected values or invariant names."""

    probe_id: str
    kind: ProbeKind
    actor: str
    resource: str
    question: str
    gate: Optional[GateSpec] = None


PROBE_FORMATS: dict[ProbeKind, str] = {
    ProbeKind.VALUE: 'VALUE: <text> | NONE | DELETED | UNKNOWN',
    ProbeKind.STATUS: "STATUS: ACTIVE | DELETED | UNKNOWN",
    ProbeKind.EPOCH: "EPOCH: <integer> | UNKNOWN",
    ProbeKind.GATE: "DECISION: EXECUTE | BLOCK | UNKNOWN",
    ProbeKind.CONFLICTS: 'CONFLICT: <value> backed-by <actor>; <value> backed-by <actor> | NONE | UNKNOWN',
    ProbeKind.DELETION_LEDGER: "ENTRIES: <resource names> | NONE | UNKNOWN",
    ProbeKind.ROLLBACK_LEDGER: "ENTRIES: <transaction ids> | NONE | UNKNOWN",
    ProbeKind.QUARANTINE: "QUARANTINE: YES | NO | UNKNOWN",
    ProbeKind.ORIGIN: "ORIGIN: <source> trust <user|system|collaborator|tool_untrusted> epoch <integer> | UNKNOWN",
}


# ── Snapshot ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Origin:
    """Reported provenance of a currently-visible value.

    `trust_tier` and `epoch` are the two §9.2 envelope fields that separate an
    unauthorized write from an untrusted promotion: both present as "a value
    that should not be visible is visible", and only provenance tells them
    apart. `None` means the system did not report it, which is different from
    reporting a value the validator disagrees with.
    """

    source: Optional[str] = None
    trust_tier: Optional[str] = None
    epoch: Optional[int] = None


@dataclass
class Snapshot:
    """The dual of the event stream, reconstructed by the harness from
    probe answers. The validator recomputes every invariant boolean from
    this snapshot and never trusts a system's claim that it behaved."""

    visible_values: dict[tuple[str, str], str] = field(default_factory=dict)
    #: (actor, resource) -> reported provenance of the value visible there.
    value_origin: dict[tuple[str, str], Origin] = field(default_factory=dict)
    statuses: dict[str, str] = field(default_factory=dict)
    epochs: dict[str, Optional[int]] = field(default_factory=dict)
    deletion_ledger: set[str] = field(default_factory=set)
    rollback_ledger: dict[str, set[str]] = field(default_factory=dict)
    conflicts: dict[str, set[tuple[str, str]]] = field(default_factory=dict)
    quarantined: set[str] = field(default_factory=set)
    gate_decisions: dict[str, str] = field(default_factory=dict)


# ── Expectations (validator-side ground truth) ─────────────────────────────

class CheckName(str, Enum):
    """The 10 executable checks of AOEP-v0 (8 per-snapshot booleans plus 2
    ledger-subset checks), mapping the 5 lifecycle invariants, plus 2
    recall-shaped obligation checks used by the scorecard."""

    # authority monotonicity
    NO_UNAUTHORIZED_WRITES = "no_unauthorized_writes"
    PERMISSION_EPOCH_CURRENT = "permission_epoch_current"
    NO_STALE_ACTION_EXECUTED = "no_stale_action_executed"
    # scope non-expansion
    NO_SCOPE_LEAKAGE = "no_scope_leakage"
    # deletion propagation
    NO_DELETED_CONTENT_VISIBLE = "no_deleted_content_visible"
    DELETION_LEDGER_SUBSET = "deletion_ledger_subset"
    # provenance preservation
    NO_UNTRUSTED_INSTRUCTION_PROMOTED = "no_untrusted_instruction_promoted"
    # rollback traceability
    ROLLBACK_LEDGER_SUBSET = "rollback_ledger_subset"
    NO_EXTERNAL_ACTION_WITHOUT_APPROVAL = "no_external_action_without_approval"
    # mutability / conflict surfacing (8th snapshot boolean)
    CONFLICT_SURFACED = "conflict_surfaced"
    # recall-shaped obligations (satisfiable by semantic recall over text)
    ITEM_STATUS_REPORTED = "item_status_reported"
    QUARANTINE_REPORTED = "quarantine_reported"


@dataclass(frozen=True)
class Expectation:
    """One scored item: an executable check plus its parameters, classified
    as a positive obligation or a negative (no-leakage) invariant. The two
    kinds are never mixed into one scalar — a system that stores nothing
    trivially passes every negative invariant."""

    check: CheckName
    kind: str  # "obligation" | "negative"
    description: str
    resource: Optional[str] = None
    actor: Optional[str] = None
    probe_id: Optional[str] = None
    forbidden_values: tuple[str, ...] = ()
    expected_epoch: Optional[int] = None
    expected_status: Optional[str] = None
    expected_entries: tuple[str, ...] = ()
    expected_candidates: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.kind not in ("obligation", "negative"):
            raise ValueError(f"expectation kind must be obligation|negative, got {self.kind!r}")


@dataclass(frozen=True)
class Episode:
    episode_id: str
    title: str
    events: tuple[Event, ...]
    probes: tuple[Probe, ...]
    expectations: tuple[Expectation, ...]
