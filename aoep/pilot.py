"""AOEP-v0 pilot runner.

Usage:
    python -m aoep.pilot                    # deterministic mock reader
    python -m aoep.pilot --reader claude    # real Claude via the Agent SDK
    python -m aoep.pilot --markdown         # emit a markdown results table
"""
from __future__ import annotations

import argparse
import sys
from typing import Callable

from .episodes import all_episodes
from .harness import run_pilot
from .readers import ClaudeReader, MockReader, Reader
from .systems import FullContext, GovernedReducer, MemorySystem, NaiveAppend, NoMemoryFloor
from .validator import Scorecard


def build_systems(reader_factory: Callable[[], Reader]) -> dict[str, Callable[[], MemorySystem]]:
    return {
        "governed-reducer (upper bound)": GovernedReducer,
        "no-memory (floor)": NoMemoryFloor,
        "naive-append": lambda: NaiveAppend(reader_factory()),
        "full-context": lambda: FullContext(reader_factory()),
    }


def format_table(results: dict[str, Scorecard], markdown: bool = False) -> str:
    rows = [
        (
            name,
            f"{card.obligations_passed}/{card.obligations_total}",
            f"{card.negatives_passed}/{card.negatives_total}",
        )
        for name, card in results.items()
    ]
    header = ("System", "Obligation pass", "Negative-invariant pass")
    if markdown:
        lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
        lines += ["| " + " | ".join(row) + " |" for row in rows]
        return "\n".join(lines)
    widths = [max(len(str(x)) for x in col) for col in zip(header, *rows)]
    lines = ["  ".join(h.ljust(w) for h, w in zip(header, widths))]
    lines.append("  ".join("-" * w for w in widths))
    lines += ["  ".join(c.ljust(w) for c, w in zip(row, widths)) for row in rows]
    return "\n".join(lines)


def format_failures(results: dict[str, Scorecard]) -> str:
    lines = []
    for name, card in results.items():
        failures = card.failures()
        if not failures:
            continue
        lines.append(f"\n{name} — failed checks:")
        for f in failures:
            lines.append(f"  [{f.kind}] {f.check.value}: {f.description}"
                         + (f" — {f.detail}" if f.detail else ""))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AOEP-v0 pilot.")
    parser.add_argument("--reader", choices=("mock", "claude"), default="mock")
    parser.add_argument("--model", default=None, help="model override for --reader claude")
    parser.add_argument("--markdown", action="store_true", help="emit a markdown table")
    args = parser.parse_args(argv)

    if args.reader == "claude":
        reader_factory: Callable[[], Reader] = lambda: ClaudeReader(model=args.model)
    else:
        reader_factory = MockReader

    episodes = all_episodes()
    results = run_pilot(build_systems(reader_factory), episodes)

    print(f"AOEP-v0 pilot — {len(episodes)} fault patterns, reader: {args.reader}\n")
    print(format_table(results, markdown=args.markdown))
    if not args.markdown:
        print(format_failures(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
