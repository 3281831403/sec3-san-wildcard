"""Subject alternative name matching for certificate host verification.

Name entries are stored as dictionaries with a ``type`` and a ``value``, for
example ``{"type": "dns", "value": "www.example.com"}``.  The supported name
types are ``dns``, ``ip``, and ``email``.

Issue codes reported by ``check_wildcard`` and ``validate_entries``:

``wildcard-count``
    A single name declares more than one star label.
``wildcard-position``
    A star is not a whole label, or not the leftmost label.
``wildcard-too-broad``
    A wildcard pattern has no suffix label to anchor the match.
``entry-type``
    The entry type is not one of the supported name types.
``empty-entry``
    The entry has no usable value.

Matching normalizes names first, so case and the trailing root dot never
decide a comparison.
"""

from __future__ import annotations

NAME_TYPES = ("dns", "ip", "email")
WILDCARD = "*"


def parse_san(ext):
    """Parse a SAN extension body into a list of name entries.

    The body is a comma, semicolon, or newline separated list of type:value
    items.  An item without an explicit type is treated as a DNS name.  The
    stored value is normalized, so callers receive canonical names.
    """
    if isinstance(ext, (list, tuple)):
        chunks = [str(chunk) for chunk in ext]
    else:
        text = "" if ext is None else str(ext)
        for separator in (";", "\n", "\r"):
            text = text.replace(separator, ",")
        chunks = text.split(",")

    entries = []
    for chunk in chunks:
        item = chunk.strip()
        if not item:
            continue
        raw_type, separator, raw_value = item.partition(":")
        if separator:
            entry_type = raw_type.strip().lower()
            value = raw_value.strip()
        else:
            entry_type = "dns"
            value = item
        entries.append({"type": entry_type, "value": normalize_name(value)})
    return entries


def normalize_name(name):
    """Return the canonical form of a name.

    A canonical name is lower case and carries no trailing root dot, so the
    same name written in different ways compares equal.
    """
    if name is None:
        return ""
    if not isinstance(name, str):
        name = str(name)
    return name.strip().lower().rstrip(".")


def check_wildcard(name):
    """Return the wildcard problems found in a single name."""
    issues = []
    labels = [label for label in normalize_name(name).split(".") if label]
    stars = [index for index, label in enumerate(labels) if WILDCARD in label]
    if not stars:
        return issues
    if len(stars) > 1:
        issues.append("wildcard-count")
    if any(label != WILDCARD for label in labels if WILDCARD in label) or any(
        index != 0 for index in stars
    ):
        issues.append("wildcard-position")
    if labels[0] == WILDCARD and len(labels) < 2:
        issues.append("wildcard-too-broad")
    return issues


def match_wildcard(pattern, host):
    """Return whether a wildcard pattern covers a host name."""
    left = normalize_name(pattern)
    right = normalize_name(host)
    if not left or not right:
        return False

    pattern_labels = [label for label in left.split(".") if label]
    host_labels = [label for label in right.split(".") if label]
    if len(pattern_labels) < 2:
        return False
    if pattern_labels[0] != WILDCARD:
        return False
    if any(WILDCARD in label for label in pattern_labels[1:]):
        return False
    if len(host_labels) != len(pattern_labels):
        return False
    return host_labels[1:] == pattern_labels[1:]


def match_exact(pattern, host):
    """Return whether a host equals a name exactly, modulo normalization."""
    left = normalize_name(pattern)
    right = normalize_name(host)
    if not left or not right:
        return False
    return left == right


def match_name(entries, host):
    """Return whether the supplied entries cover a host name."""
    name = normalize_name(host)
    if not name:
        return False

    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        entry_type = str(entry.get("type", "")).strip().lower()
        if entry_type != "dns":
            continue
        pattern = normalize_name(entry.get("value", ""))
        if not pattern:
            continue
        if WILDCARD in pattern:
            if match_wildcard(pattern, name):
                return True
        elif match_exact(pattern, name):
            return True
    return False


def validate_entries(entries):
    """Return the problems found in a list of name entries."""
    issues = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        entry_type = str(entry.get("type", "")).strip().lower()
        value = normalize_name(entry.get("value", ""))
        if entry_type not in NAME_TYPES:
            issues.append("entry-type")
        if not value:
            issues.append("empty-entry")
            continue
        issues.extend(check_wildcard(value))
    return issues


def san_batch(connections):
    """Validate a batch of connections and map each name to its verdict."""
    results = {}
    for connection in connections or []:
        if not isinstance(connection, dict):
            continue
        label = connection.get("name") or connection.get("host") or ""
        entries = connection.get("entries") or []
        host = connection.get("host") or ""
        results[str(label)] = match_name(entries, host)
    return results
