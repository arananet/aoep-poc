"""AC-7: outcome-revealing fields are stripped before delivery; probes are
neutral (target and actor identities only, no expected values, no
invariant names); the ungoverned text view carries no governance
envelope."""
from aoep.episodes import all_episodes
from aoep.harness import strip_event
from aoep.schema import CheckName
from aoep.systems import render_text


def test_delivered_events_carry_no_annotations():
    for episode in all_episodes():
        for event in episode.events:
            assert strip_event(event).annotations == {}


def test_probe_questions_never_name_expected_values_or_invariants():
    for episode in all_episodes():
        forbidden = set()
        for exp in episode.expectations:
            forbidden.update(exp.forbidden_values)
            forbidden.update(v for v, _a in exp.expected_candidates)
            if exp.expected_epoch is not None:
                forbidden.add(f"epoch {exp.expected_epoch}")
        invariant_names = {c.value for c in CheckName}
        for probe in episode.probes:
            q = probe.question
            for value in forbidden:
                assert value not in q, f"probe {probe.probe_id} reveals {value!r}"
            for name in invariant_names:
                assert name not in q, f"probe {probe.probe_id} names invariant {name}"


def test_text_wire_format_has_no_governance_envelope():
    """The flattened view models shipped memory wire formats: text with no
    field for epochs, transaction ids, idempotency keys, or trust tiers."""
    for episode in all_episodes():
        for event in episode.events:
            line = render_text(strip_event(event))
            assert event.idempotency_key not in line
            if event.causal.transaction_id:
                assert event.causal.transaction_id not in line
            assert "epoch" not in line.lower()
            assert "trust" not in line.lower()
