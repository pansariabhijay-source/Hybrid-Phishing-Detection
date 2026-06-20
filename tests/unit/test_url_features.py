"""Unit tests for URL feature extraction."""

import pytest
from ml.features.url_features import extract_url_features, FEATURE_NAMES


def test_feature_count():
    features, names = extract_url_features("https://google.com")
    assert len(features) == 35
    assert len(names) == 35
    assert names == FEATURE_NAMES


def test_known_safe_url():
    features, _ = extract_url_features("https://www.google.com/search?q=test")
    feat = dict(zip(FEATURE_NAMES, features))
    assert feat["url_length"] > 0
    assert feat["is_https"] == 1.0
    assert feat["has_ip_in_url"] == 0.0
    assert feat["num_dots"] >= 2


def test_suspicious_url():
    features, _ = extract_url_features(
        "http://paypa1-login-secure.xyz/account/verify?token=abc123"
    )
    feat = dict(zip(FEATURE_NAMES, features))
    assert feat["is_https"] == 0.0
    assert feat["url_length"] > 40
    assert feat["num_hyphens"] >= 1
    assert feat["typosquat_min_distance"] <= 2  # close to "paypal"


def test_ip_url():
    features, _ = extract_url_features("http://192.168.1.1/admin")
    feat = dict(zip(FEATURE_NAMES, features))
    assert feat["has_ip_in_url"] == 1.0


def test_homoglyph_detection():
    # Cyrillic 'а' (U+0430) in "pаypal"
    features, _ = extract_url_features("http://pаypal.com/login")
    feat = dict(zip(FEATURE_NAMES, features))
    assert feat["homoglyph_count"] >= 1


def test_high_entropy_domain():
    features, _ = extract_url_features("http://xk3p9mq2wn.com/a")
    feat = dict(zip(FEATURE_NAMES, features))
    assert feat["domain_entropy"] > 3.0


def test_url_shortener():
    features, _ = extract_url_features("https://bit.ly/3abcXYZ")
    feat = dict(zip(FEATURE_NAMES, features))
    assert feat["is_url_shortener"] == 1.0


def test_long_subdomain():
    features, _ = extract_url_features(
        "http://secure-account-verify-login.paypal.evil.com/"
    )
    feat = dict(zip(FEATURE_NAMES, features))
    assert feat["subdomain_length"] > 20
    assert feat["brand_in_subdomain"] == 1.0


@pytest.mark.parametrize("url", [
    "not-a-url",
    "",
    "ftp://files.example.com",
])
def test_edge_cases_do_not_crash(url):
    features, names = extract_url_features(url)
    assert len(features) == 35
