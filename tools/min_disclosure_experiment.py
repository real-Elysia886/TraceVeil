"""Compatibility import for the consolidated research experiment."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from research import min_disclosure_experiment as _experiment

G = _experiment.G
A = _experiment.A
answers = _experiment.answers
indexed_answers = _experiment.indexed_answers
serialise = _experiment.serialise
independent_audit = _experiment.independent_audit


def rows(mode):
    return _experiment.rows(mode, pseudonymized=False)


def report():
    return _experiment.report()


if __name__ == "__main__":
    report()
