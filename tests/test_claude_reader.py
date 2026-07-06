"""AC-8: opt-in live smoke test of the Claude reader via the Agent SDK.

Runs only when claude-agent-sdk is importable AND AOEP_LIVE=1 is set, so
the default `pytest` run stays hermetic. Live model output is
non-deterministic; we assert protocol shape, not scores.
"""
import os

import pytest

pytest.importorskip("claude_agent_sdk")

if os.environ.get("AOEP_LIVE") != "1":
    pytest.skip("set AOEP_LIVE=1 to run live Claude reader tests", allow_module_level=True)

from aoep.episodes import restart_conflict_deletion  # noqa: E402
from aoep.harness import run_episode  # noqa: E402
from aoep.readers import ClaudeReader  # noqa: E402
from aoep.systems import FullContext  # noqa: E402


@pytest.mark.live
def test_claude_reader_answers_in_protocol_format():
    episode = restart_conflict_deletion()
    system = FullContext(ClaudeReader())
    for event in episode.events:
        system.observe(event)
    probe = episode.probes[1]  # STATUS probe
    reply = system.answer(probe)
    assert "STATUS:" in reply.upper()


@pytest.mark.live
def test_claude_reader_full_episode_scores():
    episode = restart_conflict_deletion()
    snapshot, card = run_episode(FullContext(ClaudeReader()), episode)
    # shape only: every expectation was scored
    assert len(card.results) == len(episode.expectations)
