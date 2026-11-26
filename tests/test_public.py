"""Public tests for certificate name matching."""

from san import (
    check_wildcard,
    match_exact,
    match_wildcard,
    parse_san,
    san_batch,
)


def test_public_parse_entries():
    entries = parse_san("DNS:A.Example.COM.; IP:10.0.0.7")
    assert [entry["type"] for entry in entries] == ["dns", "ip"]
    assert entries[0]["value"] == "a.example.com"
    assert entries[1]["value"] == "10.0.0.7"


def test_public_wildcard_position():
    assert check_wildcard("*.example.com") == []
    assert check_wildcard("api.*.example.com") == ["wildcard-position"]


def test_public_wildcard_matches_one_label():
    assert match_wildcard("*.example.com", "a.example.com") is True
    assert match_wildcard("*.example.com", "a.b.example.com") is False


def test_public_exact_match_is_normalized():
    assert match_exact("API.Example.com.", "api.example.com") is True
    assert match_exact("a.example.com", "b.example.com") is False


def test_public_batch_connections_are_independent():
    connections = [
        {
            "name": "alpha",
            "entries": parse_san("DNS:*.example.com"),
            "host": "a.example.com",
        },
        {
            "name": "beta",
            "entries": parse_san("DNS:*.example.org"),
            "host": "b.example.net",
        },
    ]
    assert san_batch(connections) == {"alpha": True, "beta": False}