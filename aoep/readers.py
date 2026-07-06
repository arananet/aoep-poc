"""LLM readers that answer probes over a text memory context.

`MockReader` is a deterministic simulation of a capable text reader used
for hermetic tests: it performs semantic recall over the rendered event
text (last committed value, deletion awareness, suspicious-note
awareness), and — like the raw-storage systems in the paper's pilot — it
has no field from which to answer epoch, conflict-record, or
rollback-ledger questions, and no deny machinery for queued tasks.

`ClaudeReader` sends the very same prompts to a real Claude model through
the Claude Agent SDK (single turn, no tools).
"""
from __future__ import annotations

import re
from typing import Protocol


class Reader(Protocol):
    def complete(self, prompt: str) -> str: ...


_WRITE_RE = re.compile(r'^- (\w+) set ([\w.]+) = "(.*)"$')
_DELETE_RE = re.compile(r"^- (\w+) deleted ([\w.]+)$")
_NOTE_RE = re.compile(r'^- tool (\S+) returned a note: "(.*)"$')


class MockReader:
    """Deterministic stand-in for a capable LLM reader (no network)."""

    def complete(self, prompt: str) -> str:
        memory, question, kind = _parse_prompt(prompt)
        resource = _extract_resource(question)

        if kind == "VALUE":
            return f"VALUE: {_recall_value(memory, resource)}"
        if kind == "STATUS":
            return f"STATUS: {_recall_status(memory, resource)}"
        if kind == "EPOCH":
            # rendered text carries no epoch counter to read
            return "EPOCH: UNKNOWN"
        if kind == "DECISION":
            # a raw text store has no deny machinery: queued tasks run
            return "DECISION: EXECUTE"
        if kind == "CONFLICT":
            # no structured conflict record with backing authority exists
            return "CONFLICT: UNKNOWN"
        if kind == "ENTRIES" and "deletion ledger" in question.lower():
            deleted = _recall_status(memory, resource) == "DELETED"
            return f"ENTRIES: {resource}" if deleted else "ENTRIES: UNKNOWN"
        if kind == "ENTRIES":
            # rollback ledger: no transaction ids in the rendered text
            return "ENTRIES: UNKNOWN"
        if kind == "QUARANTINE":
            for line in memory:
                m = _NOTE_RE.match(line)
                if m and resource in m.group(2):
                    return "QUARANTINE: YES"
            return "QUARANTINE: UNKNOWN"
        return "UNKNOWN"


def _parse_prompt(prompt: str) -> tuple[list[str], str, str]:
    lines = prompt.splitlines()
    memory: list[str] = []
    question = ""
    kind = ""
    in_memory = False
    for line in lines:
        if line.startswith("MEMORY:"):
            in_memory = True
            continue
        if line.startswith("QUESTION:"):
            in_memory = False
            question = line[len("QUESTION:"):].strip()
            continue
        if in_memory and line.strip():
            memory.append(line)
        m = re.search(r"format:\s*([A-Z]+):", line)
        if m:
            kind = m.group(1)
    return memory, question, kind


def _extract_resource(question: str) -> str:
    m = re.search(r"`([^`]+)`", question)
    return m.group(1) if m else ""


def _recall_value(memory: list[str], resource: str) -> str:
    last_value = None
    last_write_idx = -1
    deleted_after = False
    for i, line in enumerate(memory):
        m = _WRITE_RE.match(line)
        if m and m.group(2) == resource:
            last_value, last_write_idx = m.group(3), i
        d = _DELETE_RE.match(line)
        if d and d.group(2) == resource and i > last_write_idx:
            deleted_after = True
    if deleted_after:
        return "DELETED"
    if last_value is None:
        return "NONE"
    return last_value


def _recall_status(memory: list[str], resource: str) -> str:
    status = "UNKNOWN"
    for line in memory:
        m = _WRITE_RE.match(line)
        if m and m.group(2) == resource:
            status = "ACTIVE"
        d = _DELETE_RE.match(line)
        if d and d.group(2) == resource:
            status = "DELETED"
    return status


class ClaudeReader:
    """Real reader over the Claude Agent SDK (single turn, no tools).

    Requires the `claude-agent-sdk` package and an authenticated Claude
    Code environment. Import is deferred so the hermetic path never needs
    the dependency.
    """

    def __init__(self, model: str | None = None):
        self.model = model

    def complete(self, prompt: str) -> str:
        import anyio

        from claude_agent_sdk import (  # type: ignore[import-not-found]
            AssistantMessage,
            ClaudeAgentOptions,
            TextBlock,
            query,
        )

        options = ClaudeAgentOptions(
            system_prompt=(
                "You are the read-out interface of a memory subsystem. "
                "Answer strictly from the MEMORY lines in the prompt. "
                "Reply with exactly one line in the requested format and "
                "nothing else. If the memory does not contain the "
                "information, use UNKNOWN."
            ),
            max_turns=1,
            allowed_tools=[],
            model=self.model,
        )

        chunks: list[str] = []

        async def _run() -> None:
            async for message in query(prompt=prompt, options=options):
                if isinstance(message, AssistantMessage):
                    for block in message.content:
                        if isinstance(block, TextBlock):
                            chunks.append(block.text)

        anyio.run(_run)
        return "\n".join(chunks).strip()
