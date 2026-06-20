"""Unit tests for Stage 1 URL Intelligence helpers."""

import pytest
from backend.app.pipeline.stage1_url_intel import (
    _damerau_levenshtein,
    _detect_homoglyph,
    _shannon_entropy,
    _brand_in_wrong_position,
)


class TestDamerauLevenshtein:
    def test_identical(self):
        assert _damerau_levenshtein("paypal", "paypal") == 0

    def test_one_substitution(self):
        assert _damerau_levenshtein("paypa1", "paypal") == 1

    def test_transposition(self):
        assert _damerau_levenshtein("googel", "google") == 1

    def test_insertion(self):
        assert _damerau_levenshtein("gooogle", "google") == 1

    def test_empty(self):
        assert _damerau_levenshtein("", "abc") == 3


class TestHomoglyphDetection:
    def test_clean_ascii(self):
        assert _detect_homoglyph("google.com") == 0

    def test_cyrillic_a(self):
        # Cyrillic 'а' (U+0430) looks like Latin 'a'
        assert _detect_homoglyph("pаypal.com") >= 1

    def test_zero_vs_o(self):
        assert _detect_homoglyph("g00gle.com") == 0  # digits, not homoglyphs


class TestShannonEntropy:
    def test_all_same(self):
        assert _shannon_entropy("aaaa") == pytest.approx(0.0)

    def test_binary(self):
        assert _shannon_entropy("abababab") == pytest.approx(1.0, rel=1e-3)

    def test_high_entropy(self):
        assert _shannon_entropy("xk3p9mq2wn7r") > 3.0


class TestBrandInWrongPosition:
    def test_brand_in_subdomain(self):
        assert _brand_in_wrong_position("paypal", "paypal.evil.com") is True

    def test_legitimate_brand_domain(self):
        assert _brand_in_wrong_position("paypal", "paypal.com") is False

    def test_no_brand(self):
        assert _brand_in_wrong_position("paypal", "totallylegit.com") is False

    def test_brand_in_path(self):
        assert _brand_in_wrong_position("paypal", "evil.com") is False
