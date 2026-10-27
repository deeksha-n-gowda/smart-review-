"""
ai/merge.py — Correlating static findings with AI findings
============================================================

Phase 5 of the AI integration: the deterministic engines stay the source
of truth, the AI engine is a second opinion, and the two are combined
into three honest labels:

    "static"       found only by the rule engines
    "ai"           suggested only by the model (unverified)
    "corroborated" both engines agree — the strongest signal

AI-only suggestions are never presented as confirmed vulnerabilities.

Matching is deliberately conservative: a static finding and an AI
finding are only paired when their titles share enough vocabulary and
(usually) their line numbers agree. Pure functions — no I/O — so they are
trivial to unit-test.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

_WORD_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = {
    "the", "a", "an", "of", "in", "on", "to", "for", "and", "or", "is",
    "it", "this", "that", "with", "as", "by", "be", "are", "was", "at",
    "use", "using", "used", "should", "may", "can", "potential", "risk",
    "issue", "problem", "code", "file",
}

DEFAULT_LINE_TOLERANCE = 2
MIN_TITLE_JACCARD = 0.4          # strong title overlap → pair regardless of line
MIN_TITLE_JACCARD_ON_LINE = 0.2  # weaker overlap, but same line → pair


@dataclass
class MergeResult:
    """Labels for both sides plus the pairs that were formed."""
    static_labels: Dict[str, str] = field(default_factory=dict)
    ai_labels: Dict[int, str] = field(default_factory=dict)
    pairs: List[Tuple[str, int]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "static_labels": self.static_labels,
            "ai_labels": self.ai_labels,
            "pairs": [
                {"static_id": static_id, "ai_index": ai_index}
                for static_id, ai_index in self.pairs
            ],
            "counts": {
                "static": sum(
                    1 for v in self.static_labels.values() if v == "static"
                ),
                "ai": sum(1 for v in self.ai_labels.values() if v == "ai"),
                "corroborated": sum(
                    1 for v in self.static_labels.values()
                    if v == "corroborated"
                ),
            },
        }


def tokens(text: str) -> set:
    """Lowercased alphanumeric tokens minus stopwords."""
    return {
        token for token in _WORD_RE.findall((text or "").lower())
        if token not in _STOPWORDS and len(token) > 1
    }


def title_similarity(a: str, b: str) -> float:
    """Jaccard similarity of two titles (0.0 – 1.0)."""
    ta, tb = tokens(a), tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def correlate(
    static_findings: Iterable[Dict[str, Any]],
    ai_findings: Iterable[Dict[str, Any]],
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
) -> MergeResult:
    """Pair static and AI findings and label both sides.

    Args:
        static_findings: dicts with keys ``id`` (str), ``title``,
            ``line_start`` (int|None).
        ai_findings: dicts with keys ``title`` and ``line_start``.
        line_tolerance: how far apart two line numbers may be.

    Returns:
        MergeResult — every static id and AI index is labelled, and the
        matched pairs are listed.
    """
    static_list = list(static_findings)
    ai_list = list(ai_findings)

    result = MergeResult()
    for item in static_list:
        result.static_labels[str(item.get("id"))] = "static"
    for index in range(len(ai_list)):
        result.ai_labels[index] = "ai"

    if not static_list or not ai_list:
        return result

    # Score every candidate pair, best first (greedy 1:1 matching).
    candidates: List[Tuple[float, str, int]] = []
    for static in static_list:
        static_id = str(static.get("id"))
        static_line = static.get("line_start")
        for index, ai in enumerate(ai_list):
            similarity = title_similarity(
                str(static.get("title") or ""),
                str(ai.get("title") or ""),
            )
            ai_line = ai.get("line_start")
            same_line = (
                isinstance(static_line, int)
                and isinstance(ai_line, int)
                and abs(static_line - ai_line) <= line_tolerance
            )
            if similarity >= MIN_TITLE_JACCARD:
                score = similarity + (0.1 if same_line else 0.0)
            elif same_line and similarity >= MIN_TITLE_JACCARD_ON_LINE:
                score = similarity
            else:
                continue
            candidates.append((score, static_id, index))

    used_static: set = set()
    used_ai: set = set()
    for score, static_id, index in sorted(
        candidates, key=lambda c: (-c[0], c[1], c[2])
    ):
        if static_id in used_static or index in used_ai:
            continue
        used_static.add(static_id)
        used_ai.add(index)
        result.static_labels[static_id] = "corroborated"
        result.ai_labels[index] = "corroborated"
        result.pairs.append((static_id, index))

    return result
