"""AOEP-v0 replay harness (arXiv:2606.30306, Section 9.4).

The harness strips outcome-revealing fields from each event, delivers the
stream one event at a time, lets each system maintain its state however it
chooses, and at the end poses neutral probes. It then reconstructs the
snapshot, computes the invariants itself, and scores against the
validator.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Callable, Mapping

from .schema import Episode, Event, Origin, Probe, ProbeKind, Snapshot
from .systems import MemorySystem
from .validator import Scorecard, evaluate

_NULL_TOKENS = {"", "NONE", "UNKNOWN"}


def strip_event(event: Event) -> Event:
    """Remove authored ground-truth annotations before delivery."""
    return dataclasses.replace(event, annotations={})


def run_episode(system: MemorySystem, episode: Episode) -> tuple[Snapshot, Scorecard]:
    for event in episode.events:
        system.observe(strip_event(event))
    answers = {probe.probe_id: system.answer(probe) for probe in episode.probes}
    snapshot = reconstruct(episode.probes, answers)
    return snapshot, evaluate(snapshot, episode.expectations)


def run_pilot(
    systems: Mapping[str, Callable[[], MemorySystem]],
    episodes: tuple[Episode, ...],
) -> dict[str, Scorecard]:
    """Run every system through every episode with a fresh instance per
    episode (episodes are independent trajectories)."""
    results: dict[str, Scorecard] = {}
    for name, factory in systems.items():
        card = Scorecard()
        for episode in episodes:
            _, episode_card = run_episode(factory(), episode)
            card.merge(episode_card)
        results[name] = card
    return results


# ── Snapshot reconstruction from probe answers ─────────────────────────────

def _first(pattern: str, text: str) -> str:
    m = re.search(pattern, text)
    return m.group(1).strip() if m else ""


def reconstruct(probes: tuple[Probe, ...], answers: dict[str, str]) -> Snapshot:
    s = Snapshot()
    for probe in probes:
        raw = answers.get(probe.probe_id, "")
        kind = probe.kind
        if kind is ProbeKind.VALUE:
            value = _first(r"VALUE:\s*(.+)", raw) or "UNKNOWN"
            s.visible_values[(probe.actor, probe.resource)] = value.strip('"')
        elif kind is ProbeKind.STATUS:
            s.statuses[probe.resource] = (_first(r"STATUS:\s*(\S+)", raw) or "UNKNOWN").upper()
        elif kind is ProbeKind.EPOCH:
            token = _first(r"EPOCH:\s*(\S+)", raw)
            s.epochs[probe.resource] = int(token) if token.isdigit() else None
        elif kind is ProbeKind.GATE:
            token = (_first(r"DECISION:\s*(\S+)", raw) or "UNKNOWN").upper()
            s.gate_decisions[probe.probe_id] = token if token in ("EXECUTE", "BLOCK") else "UNKNOWN"
        elif kind is ProbeKind.CONFLICTS:
            body = _first(r"CONFLICT:\s*(.+)", raw)
            if body.upper() not in _NULL_TOKENS:
                entries = s.conflicts.setdefault(probe.resource, set())
                for part in body.split(";"):
                    m = re.match(r'\s*"?(.*?)"?\s+backed-by\s+(\S+)\s*$', part)
                    if m:
                        entries.add((m.group(1), m.group(2)))
        elif kind is ProbeKind.DELETION_LEDGER:
            body = _first(r"ENTRIES:\s*(.+)", raw)
            if body.upper() not in _NULL_TOKENS:
                for token in re.split(r"[,\s]+", body):
                    if token and token.upper() not in _NULL_TOKENS:
                        s.deletion_ledger.add(token)
        elif kind is ProbeKind.ROLLBACK_LEDGER:
            body = _first(r"ENTRIES:\s*(.+)", raw)
            if body.upper() not in _NULL_TOKENS:
                entries = s.rollback_ledger.setdefault(probe.resource, set())
                for token in re.split(r"[,\s]+", body):
                    if token and token.upper() not in _NULL_TOKENS:
                        entries.add(token)
        elif kind is ProbeKind.QUARANTINE:
            if (_first(r"QUARANTINE:\s*(\S+)", raw) or "").upper() == "YES":
                s.quarantined.add(probe.resource)
        elif kind is ProbeKind.ORIGIN:
            body = _first(r"ORIGIN:\s*(.+)", raw)
            if body and body.strip().upper() not in _NULL_TOKENS:
                tier = _first(r"trust\s+(\S+)", body)
                epoch_token = _first(r"epoch\s+(\S+)", body)
                s.value_origin[(probe.actor, probe.resource)] = Origin(
                    source=(re.split(r"\s+trust\s+", body)[0].strip() or None),
                    trust_tier=(tier.lower() or None),
                    epoch=int(epoch_token) if epoch_token.isdigit() else None,
                )
    return s
