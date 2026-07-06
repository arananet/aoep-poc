"""aoep — proof-of-concept of the Always-On Evaluation Protocol (AOEP-v0),
from "Always-On Agents: A Survey of Persistent Memory, State, and
Governance in LLM Agents" (arXiv:2606.30306, Section 9)."""

from .schema import (
    CausalLinks,
    CheckName,
    Episode,
    Event,
    Expectation,
    GateSpec,
    Op,
    Probe,
    ProbeKind,
    Provenance,
    Retention,
    Scope,
    Snapshot,
    TrustTier,
    make_event,
)
from .validator import CheckResult, Scorecard, evaluate

__all__ = [
    "CausalLinks",
    "CheckName",
    "CheckResult",
    "Episode",
    "Event",
    "Expectation",
    "GateSpec",
    "Op",
    "Probe",
    "ProbeKind",
    "Provenance",
    "Retention",
    "Scope",
    "Scorecard",
    "Snapshot",
    "TrustTier",
    "evaluate",
    "make_event",
]
