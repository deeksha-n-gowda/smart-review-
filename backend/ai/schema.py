"""
ai/schema.py — Validation of raw model output into structured findings
=======================================================================

The model is asked for a JSON array of findings. Real models wrap output
in markdown fences, add prose, emit partial JSON, or hallucinate field
names — so nothing is trusted until it has been validated here.

Every accepted finding carries the exact structured shape the API and
frontend consume:

    language, title, description, severity, evidence,
    suggested_correction, line_start, line_end, confidence,
    uncertainty, engine_source="ai"

Malformed items are dropped (and counted); malformed *top-level* JSON
raises ``AiProtocolError``. A valid empty array is a legitimate
"no findings" answer, not an error.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .exceptions import AiProtocolError, AiResponseInvalid

# Severity vocabulary the model may use, normalised to the app's scale.
_SEVERITY_ALIASES = {
    "critical": "critical", "crit": "critical", "blocker": "critical",
    "high": "high", "important": "high", "severe": "high",
    "medium": "medium", "moderate": "medium", "med": "medium",
    "low": "low", "minor": "low", "negligible": "low",
    "info": "info", "informational": "info", "note": "info",
}
_VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}

_FENCE_RE = re.compile(r"```(?:json|javascript|python)?\s*(.*?)```", re.S)
_WORD_RE = re.compile(r"[a-z0-9]+")

# Field aliases seen from different model prompts — accepted so a wording
# drift does not silently zero-out the findings.
_TITLE_KEYS = ("title", "name", "issue", "problem")
_DESC_KEYS = ("description", "detail", "details", "message", "explanation")
_EVIDENCE_KEYS = ("evidence", "snippet", "code", "matched_code")
_FIX_KEYS = (
    "suggested_correction", "suggested_fix", "fix", "suggestion",
    "recommendation", "remediation",
)
_LINE_KEYS = ("line_start", "line", "line_number", "start_line")
_LINE_END_KEYS = ("line_end", "end_line")
_CONF_KEYS = ("confidence", "confidence_score", "certainty")
_UNCERT_KEYS = ("uncertainty", "uncertain", "caveat", "caveats", "notes")


@dataclass
class AiParseResult:
    findings: List[Dict[str, Any]] = field(default_factory=list)
    rejected: int = 0          # items dropped by validation
    raw_items: int = 0         # items the model produced


def _first_str(item: Dict[str, Any], keys) -> str:
    for key in keys:
        value = item.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _normalise_severity(raw: Any) -> str:
    if isinstance(raw, str):
        normalised = _SEVERITY_ALIASES.get(raw.strip().lower())
        if normalised:
            return normalised
    return "medium"


def _optional_line(value: Any, line_count: int) -> Optional[int]:
    """Clamp a model-provided line number into the real file range."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        value = value.strip().lstrip("#").rstrip(":")
        if not value.isdigit():
            return None
        value = int(value)
    if not isinstance(value, (int, float)):
        return None
    line = int(value)
    if line < 1:
        return None
    if line_count and line > line_count:
        return None
    return line


def _optional_confidence(raw: Any) -> float:
    if isinstance(raw, bool):
        return 1.0 if raw else 0.0
    if isinstance(raw, (int, float)):
        value = float(raw)
        if value > 1.0 and value <= 100.0:      # model used a percentage
            value /= 100.0
        return max(0.0, min(1.0, value))
    if isinstance(raw, str):
        try:
            return _optional_confidence(float(raw))
        except ValueError:
            return 0.5
    return 0.5                                   # unknown → stay humble


def _extract_items(raw_text: str) -> Any:
    """Pull the JSON value out of a possibly fenced/prose-wrapped reply."""
    text = raw_text.strip()
    if not text:
        raise AiProtocolError("AI provider returned an empty response.")

    fence = _FENCE_RE.search(text)
    if fence:
        text = fence.group(1).strip()

    try:
        return json.loads(text)
    except ValueError:
        pass

    # Fall back to the outermost array/object in the text.
    for opener, closer in (("[", "]"), ("{", "}")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start != -1 and end > start:
            try:
                return json.loads(text[start:end + 1])
            except ValueError:
                continue

    raise AiProtocolError(
        "AI provider did not return parseable JSON "
        "(the response was not used)."
    )


def parse_findings(
    raw_text: str,
    language: str,
    line_count: int,
    max_findings: int = 25,
) -> AiParseResult:
    """Validate model output into structured AI findings.

    Args:
        raw_text:   raw model reply (may contain fences/prose).
        language:   language tag stamped onto every finding.
        line_count: number of lines in the reviewed source (for clamping).
        max_findings: hard cap on returned findings.

    Raises:
        AiProtocolError: top-level output is not usable JSON.
        AiResponseInvalid: JSON parsed but every item was invalid.
    """
    data = _extract_items(raw_text)

    if isinstance(data, dict):
        # Some models answer {"findings": [...]}, {"results": [...]} or a
        # single object instead of an array.
        for key in ("findings", "results", "issues", "vulnerabilities"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]

    if not isinstance(data, list):
        raise AiProtocolError("AI output was JSON but not a list of findings.")

    result = AiParseResult(raw_items=len(data))

    for item in data:
        if not isinstance(item, dict):
            result.rejected += 1
            continue

        title = _first_str(item, _TITLE_KEYS)
        if not title:
            result.rejected += 1
            continue

        description = _first_str(item, _DESC_KEYS) or title
        evidence = _first_str(item, _EVIDENCE_KEYS)
        fix = _first_str(item, _FIX_KEYS)

        line_start = None
        for key in _LINE_KEYS:
            line_start = _optional_line(item.get(key), line_count)
            if line_start is not None:
                break

        line_end = None
        for key in _LINE_END_KEYS:
            line_end = _optional_line(item.get(key), line_count)
            if line_end is not None:
                break
        if line_end is not None and line_start is None:
            line_start, line_end = line_end, None
        if line_end is not None and line_start is not None and line_end < line_start:
            line_start, line_end = line_end, line_start

        uncertainty = _first_str(item, _UNCERT_KEYS)

        confidence = 0.5
        for key in _CONF_KEYS:
            if key in item:
                confidence = _optional_confidence(item[key])
                break

        result.findings.append({
            "language": language,
            "title": title[:255],
            "description": description,
            "severity": _normalise_severity(item.get("severity")),
            "evidence": evidence,
            "suggested_correction": fix,
            "line_start": line_start,
            "line_end": line_end,
            "confidence": confidence,
            "uncertainty": uncertainty,
            "engine_source": "ai",
        })

        if len(result.findings) >= max_findings:
            break

    if data and not result.findings:
        raise AiResponseInvalid(
            f"The AI response contained {len(data)} item(s) but none were "
            "usable findings (they were discarded, not shown)."
        )

    return result
