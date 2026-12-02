"""Generate and count candidate domain labels for a watch."""

import itertools
import re

CHARSETS = {
    "letters": "abcdefghijklmnopqrstuvwxyz",
    "digits": "0123456789",
}

MAX_LENGTH = 63


def alphabet(charsets) -> str:
    return "".join(CHARSETS[c] for c in ("letters", "digits") if c in charsets)


def is_valid_label(label: str) -> bool:
    """LDH rules: no hyphen at the start or end, and no '--' in positions 3-4 (reserved for IDN)."""
    if label.startswith("-") or label.endswith("-"):
        return False
    if len(label) >= 4 and label[2:4] == "--":
        return False
    return True


def pattern_regex(pattern: str):
    """'?' matches one character, '*' any run of characters. Empty pattern matches everything."""
    pattern = pattern.strip().lower()
    if not pattern:
        return None
    parts = []
    for ch in pattern:
        if ch == "?":
            parts.append(".")
        elif ch == "*":
            parts.append(".*")
        else:
            parts.append(re.escape(ch))
    return re.compile("".join(parts))


def parse_exclude(exclude: str) -> set:
    return {c for c in exclude.lower() if c.isalnum() or c == "-"}


def iter_labels(lengths, charsets, include_pattern: str = "", exclude_chars: str = ""):
    """Yield every label for the given lengths and character sets, in a stable order."""
    base = alphabet(charsets)
    if not base:
        return
    full = base + ("-" if "hyphen" in charsets else "")
    regex = pattern_regex(include_pattern)
    excluded = parse_exclude(exclude_chars)
    for length in sorted(set(int(n) for n in lengths)):
        if length < 1 or length > MAX_LENGTH:
            continue
        chars = base if length <= 2 else full
        for combo in itertools.product(chars, repeat=length):
            label = "".join(combo)
            if "-" in label and not is_valid_label(label):
                continue
            if excluded and excluded.intersection(label):
                continue
            if regex and not regex.fullmatch(label):
                continue
            yield label


def iter_domains(watch: dict):
    for label in iter_labels(
        watch["lengths"], watch["charsets"], watch.get("include_pattern", ""), watch.get("exclude_chars", "")
    ):
        for tld in watch["tlds"]:
            yield f"{label}.{tld}"


def count_labels(lengths, charsets) -> int:
    """Exact count without include/exclude filters (closed form, no iteration)."""
    k = len(alphabet(charsets))
    if k == 0:
        return 0
    hyphen = "hyphen" in charsets
    total = 0
    for length in set(int(n) for n in lengths):
        if length < 1 or length > MAX_LENGTH:
            continue
        if not hyphen or length <= 2:
            total += k ** length
            continue
        # First and last characters can't be '-', the middle ones can.
        n = k * k * (k + 1) ** (length - 2)
        # Remove labels with '--' at positions 3-4, which only exist from length 5.
        if length >= 5:
            n -= k * k * (k + 1) ** (length - 4)
        total += n
    return total


def count_domains(watch: dict, exact_limit: int = 2_000_000) -> int:
    """Number of domains a watch checks per run. Filters are applied exactly when the space is small."""
    base = count_labels(watch["lengths"], watch["charsets"])
    if (watch.get("include_pattern") or watch.get("exclude_chars")) and base <= exact_limit:
        base = sum(
            1
            for _ in iter_labels(
                watch["lengths"], watch["charsets"], watch.get("include_pattern", ""), watch.get("exclude_chars", "")
            )
        )
    return base * len(watch["tlds"])
