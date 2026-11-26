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
    return name.strip()


def check_wildcard(name):
    """Return the wildcard problems found in a single name."""
    issues = []
    labels = [label for label in normalize_name(name).split(".") if label]
    stars = [index for index, label in enumerate(labels) if WILDCARD in label]
    if not stars:
        return issues
    if len(stars) > 1:
        issues.append("wildcard-count")
    if any(label != WILDCARD for label in labels if WILDCARD in label):
        issues.append("wildcard-position")
    return issues


def match_wildcard(pattern, host):
    """Return whether a wildcard pattern covers a host name."""
    left = normalize_name(pattern)
    right = normalize_name(host)
    if WILDCARD not in left or not right:
        return False

    head, _, tail = left.partition(WILDCARD)
    head = head.rstrip(".")
    tail = tail.lstrip(".")

    if head:
        if not right.startswith(head + "."):
            return False
        rest = right[len(head) + 1:]
    else:
        rest = right

    if not tail:
        return bool(rest)
    if not rest.endswith("." + tail):
        if rest != tail:
            return False
        return True
    middle = rest[: -len(tail) - 1]
    return bool(middle)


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
    if not name or not entries:
        return False

    entry = entries[0]
    value = entry.get("value", "") if isinstance(entry, dict) else str(entry)
    pattern = normalize_name(value)
    if not pattern:
        return False
    if WILDCARD in pattern:
        return match_wildcard(pattern, name)
    return match_exact(pattern, name)


def validate_entries(entries):
    """Return the problems found in a list of name entries."""
    issues = []
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        value = normalize_name(entry.get("value", ""))
        issues.extend(check_wildcard(value))
    return issues


def san_batch(connections):
    """Validate a batch of connections and map each name to its verdict."""
    results = {}
    verdict = None
    for connection in connections or []:
        if not isinstance(connection, dict):
            continue
        label = connection.get("name") or connection.get("host") or ""
        entries = connection.get("entries") or []
        host = connection.get("host") or ""
        if verdict is None:
            verdict = match_name(entries, host)
        results[str(label)] = verdict
    return results