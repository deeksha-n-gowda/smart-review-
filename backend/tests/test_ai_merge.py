"""
tests/test_ai_merge.py — Static/AI corroboration (pure functions, no I/O)
==========================================================================

The three engine labels the product promises:

    "static"       only the rule engines found it
    "ai"           only the model suggested it (unverified)
    "corroborated" both agree (strongest signal)

Also covers conservative matching: a line-only or title-only coincidence
must NOT be enough to brand a static finding as corroborated.
"""

import pytest

from ai.merge import correlate, title_similarity


def _static(id_, title, line):
    return {"id": id_, "title": title, "line_start": line}


def _ai(title, line):
    return {"title": title, "line_start": line}


class TestTitleSimilarity:

    def test_identical_titles(self):
        assert title_similarity("SQL Injection Risk", "SQL Injection Risk") == 1.0

    def test_disjoint_titles(self):
        assert title_similarity("SQL Injection", "Unused variable") == 0.0

    def test_stopwords_do_not_count(self):
        # "the/of/in" must not make unrelated titles look similar
        assert title_similarity("the risk of the thing", "risk thing") == pytest.approx(1.0)

    def test_empty_inputs(self):
        assert title_similarity("", "SQL Injection") == 0.0


class TestCorrelate:

    def test_matching_finding_is_corroborated(self):
        static = [_static("s1", "MD5 used for password hashing", 4)]
        ai = [_ai("MD5 used for password hashing", 4)]
        result = correlate(static, ai)
        assert result.static_labels["s1"] == "corroborated"
        assert result.ai_labels[0] == "corroborated"
        assert result.pairs == [("s1", 0)]

    def test_unrelated_findings_stay_separate(self):
        static = [_static("s1", "SQL injection in query builder", 12)]
        ai = [_ai("Function is too long and complex", 40)]
        result = correlate(static, ai)
        assert result.static_labels["s1"] == "static"
        assert result.ai_labels[0] == "ai"
        assert result.pairs == []

    def test_same_line_but_unrelated_titles_not_paired(self):
        """Coincidence on a line must not mint a 'corroborated' badge."""
        static = [_static("s1", "Unused import statement", 3)]
        ai = [_ai("Possible null reference dereference", 3)]
        result = correlate(static, ai)
        assert result.static_labels["s1"] == "static"
        assert result.ai_labels[0] == "ai"

    def test_similar_title_on_nearby_line_is_paired(self):
        static = [_static("s1", "Command injection via os.system", 9)]
        ai = [_ai("Command injection risk with os.system", 10)]
        result = correlate(static, ai, line_tolerance=2)
        assert result.static_labels["s1"] == "corroborated"
        assert result.ai_labels[0] == "corroborated"

    def test_similar_title_far_line_still_paired(self):
        """Title overlap is strong evidence even if the model's line drifts."""
        static = [_static("s1", "Hardcoded API key in source", 5)]
        ai = [_ai("Hardcoded API key in source", 80)]
        result = correlate(static, ai, line_tolerance=2)
        assert result.static_labels["s1"] == "corroborated"

    def test_one_to_one_matching(self):
        """Two static findings, one AI suggestion → only one corroboration."""
        static = [
            _static("s1", "MD5 used for password hashing", 4),
            _static("s2", "MD5 used for session token", 4),
        ]
        ai = [_ai("MD5 used for password hashing", 4)]
        result = correlate(static, ai)
        corroborated = [
            sid for sid, label in result.static_labels.items()
            if label == "corroborated"
        ]
        assert len(corroborated) == 1
        assert result.ai_labels[0] == "corroborated"
        assert len(result.pairs) == 1

    def test_empty_sides(self):
        assert correlate([], [_ai("x", 1)]).static_labels == {}
        result = correlate([_static("s1", "x", 1)], [])
        assert result.ai_labels == {}
        assert result.static_labels["s1"] == "static"

    def test_counts_in_as_dict(self):
        static = [
            _static("s1", "MD5 used for password hashing", 4),
            _static("s2", "Unused variable foo", 9),
        ]
        ai = [
            _ai("MD5 used for password hashing", 4),
            _ai("Dead code block never reached", 20),
            _ai("Missing input validation on form", 33),
        ]
        counts = correlate(static, ai).as_dict()["counts"]
        assert counts == {"static": 1, "ai": 2, "corroborated": 1}
