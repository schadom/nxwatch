import asyncio
import itertools
import threading

import pytest

from nxwatch import dnscheck, names


# Name generation -------------------------------------------------------------------
def brute_force(lengths, charsets):
    base = names.alphabet(charsets)
    full = base + ("-" if "hyphen" in charsets else "")
    count = 0
    for n in lengths:
        for combo in itertools.product(full, repeat=n):
            label = "".join(combo)
            if names.is_valid_label(label):
                count += 1
    return count


@pytest.mark.parametrize("lengths", [[1], [2], [3], [4], [5], [1, 2, 3]])
@pytest.mark.parametrize("charsets", [["letters"], ["digits"], ["letters", "digits"], ["digits", "hyphen"]])
def test_count_matches_generation(lengths, charsets):
    if sum(len(names.alphabet(charsets)) ** n for n in lengths) > 200_000:
        pytest.skip("too large for brute force")
    generated = sum(1 for _ in names.iter_labels(lengths, charsets))
    assert generated == names.count_labels(lengths, charsets)
    assert generated == brute_force(lengths, charsets)


def test_known_totals():
    assert names.count_labels([3], ["letters"]) == 17_576
    assert names.count_labels([4], ["letters"]) == 456_976
    assert names.count_labels([3], ["letters", "digits", "hyphen"]) == 47_952
    # 36 * 37 * 37 * 36: a 4-character label can't have '--' in positions 3-4, since 4 is the last.
    assert names.count_labels([4], ["letters", "digits", "hyphen"]) == 1_774_224


def test_hyphen_rules():
    labels = set(names.iter_labels([4, 5], ["digits", "hyphen"]))
    assert "1-2-3" in labels
    assert "-123" not in labels and "123-" not in labels
    assert "12--3" not in labels  # positions 3-4 reserved
    assert not any("-" in x for x in names.iter_labels([1, 2], ["letters", "hyphen"]))


def test_filters():
    labels = list(names.iter_labels([3], ["letters"], include_pattern="q?a", exclude_chars="x"))
    assert all(x[0] == "q" and x[2] == "a" and "x" not in x for x in labels)
    assert len(labels) == 25


def test_domains_cover_all_tlds():
    watch = {"lengths": [1], "charsets": ["digits"], "tlds": ["at", "co.at"], "include_pattern": "", "exclude_chars": ""}
    domains = list(names.iter_domains(watch))
    assert len(domains) == 20 == names.count_domains(watch)
    assert "7.co.at" in domains


# Scan logic ------------------------------------------------------------------------
RESOLVERS = [{"address": f"10.0.0.{i}", "recursive": 1} for i in range(1, 6)]


def fake_lookup(truth, fail_on=()):
    calls = []

    async def lookup(domain, server, timeout, recursive):
        calls.append((domain, server))
        if (domain, server) in fail_on:
            return "TIMEOUT"
        return truth[domain]

    lookup.calls = calls
    return lookup


def test_scan_rotates_and_retries_on_other_resolver():
    truth = {f"d{i}.at": "NXDOMAIN" for i in range(10)}
    lookup = fake_lookup(truth, fail_on={("d0.at", "10.0.0.1")})
    progress = dnscheck.Progress(10)
    result = asyncio.run(dnscheck.scan(list(truth), RESOLVERS, lookup, parallel=3, progress=progress))
    assert result == truth
    first_round = [s for d, s in lookup.calls[:10]]
    assert len(set(first_round)) == 5  # all resolvers used
    retry = [s for d, s in lookup.calls[10:] if d == "d0.at"]
    assert retry == ["10.0.0.2"]  # retried on a different resolver
    assert progress.checked == 10 and progress.failed == 0


def test_merge_keeps_previous_on_failure_and_finds_candidates():
    prev = {"a.at": "NOERROR", "b.at": "NXDOMAIN", "c.at": "NOERROR", "d.at": "SERVFAIL"}
    scanned = {"a.at": "TIMEOUT", "b.at": "NOERROR", "c.at": "NOERROR", "d.at": "NXDOMAIN", "e.at": "NXDOMAIN"}
    new, candidates = dnscheck.merge(prev, scanned)
    assert new["a.at"] == "NOERROR"
    assert candidates == ["b.at"]
    assert new["d.at"] == "NXDOMAIN" and new["e.at"] == "NXDOMAIN"


@pytest.mark.parametrize(
    "answers,mode,expected",
    [
        (["NXDOMAIN"] * 5, "all", "NXDOMAIN"),
        (["NXDOMAIN"] * 4 + ["NOERROR"], "all", "UNSURE"),
        (["NXDOMAIN"] * 2 + ["TIMEOUT"] * 3, "all", "UNSURE"),
        (["NXDOMAIN"] * 3 + ["TIMEOUT"] * 2, "all", "NXDOMAIN"),
        (["NXDOMAIN"] * 4 + ["NOERROR"], "majority", "NXDOMAIN"),
        (["TIMEOUT", "NOERROR"], "any", "NOERROR"),
        (["TIMEOUT"] * 5, "all", "UNSURE"),
    ],
)
def test_verdict(answers, mode, expected):
    assert dnscheck.verdict(answers, mode, 3) == expected


def test_confirmation_flow():
    prev = {"a.at": "NOERROR", "b.at": "NXDOMAIN", "c.at": "NOERROR"}
    scanned = {"a.at": "NXDOMAIN", "b.at": "NOERROR", "c.at": "NXDOMAIN"}
    truth = {"a.at": "NXDOMAIN", "b.at": "NOERROR", "c.at": "NOERROR"}  # c was a glitch
    new, candidates = dnscheck.merge(prev, scanned)
    conf = asyncio.run(dnscheck.confirm(candidates, RESOLVERS, fake_lookup(truth)))
    free, registered, unsure = dnscheck.apply_confirmations(prev, new, conf)
    assert free == ["a.at"]
    assert registered == ["b.at"]
    assert unsure == []
    assert new["c.at"] == "NOERROR"


def test_cancel_stops_scan():
    truth = {f"d{i}.at": "NXDOMAIN" for i in range(1000)}
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(dnscheck.Cancelled):
        asyncio.run(dnscheck.scan(list(truth), RESOLVERS, fake_lookup(truth), cancel=cancel))


def test_progress_log_keeps_latest_and_pages_by_sequence():
    p = dnscheck.Progress(0)
    for i in range(dnscheck.LOG_SIZE + 10):
        p.log(f"d{i}.at", "1.1.1.1", "NXDOMAIN", 5)
    assert len(p.events) == dnscheck.LOG_SIZE
    assert p.events[0]["s"] == 11
    newest = p.events_after(dnscheck.LOG_SIZE + 5)
    assert [e["d"] for e in newest] == [f"d{i}.at" for i in range(dnscheck.LOG_SIZE + 5, dnscheck.LOG_SIZE + 10)]
    assert p.events_after(10**9) == []
    assert len(p.events_after(0, limit=50)) == 50


def test_scan_and_confirm_write_live_log():
    truth = {"a.at": "NXDOMAIN", "b.at": "NOERROR"}
    p = dnscheck.Progress(2)
    asyncio.run(dnscheck.scan(list(truth), RESOLVERS, fake_lookup(truth), progress=p))
    asyncio.run(dnscheck.confirm(["a.at"], RESOLVERS, fake_lookup(truth), progress=p))
    entries = list(p.events)
    assert {e["d"] for e in entries if e["p"] == "scan"} == {"a.at", "b.at"}
    conf = [e for e in entries if e["r"] == "all resolvers"]
    assert conf and conf[0]["st"] == "NXDOMAIN" and "NXDOMAIN ×5" in conf[0]["x"]


def test_failure_kinds():
    assert dnscheck.failure_kind("NXDOMAIN") is None
    assert dnscheck.failure_kind("NOERROR") is None
    assert dnscheck.failure_kind("SERVFAIL") == dnscheck.BROKEN
    for status in ("TIMEOUT", "ERROR", "REFUSED", "FORMERR"):
        assert dnscheck.failure_kind(status) == dnscheck.NO_ANSWER
    counts = dnscheck.count_failures(["NXDOMAIN", "SERVFAIL", "SERVFAIL", "TIMEOUT", "NOERROR", "REFUSED"])
    assert counts == {dnscheck.BROKEN: 2, dnscheck.NO_ANSWER: 2}


def test_scan_counts_broken_and_unanswered_separately():
    # b0/b1 are broken on every resolver, t0 times out everywhere, r0 recovers on retry,
    # x0 times out first and then gets SERVFAIL, so its latest reason (broken) counts.
    def lookup_for(domain, server):
        if domain.startswith("b"):
            return "SERVFAIL"
        if domain == "t0.at":
            return "TIMEOUT"
        if domain == "r0.at":
            return "TIMEOUT" if server == "10.0.0.1" else "NXDOMAIN"
        if domain == "x0.at":
            return "TIMEOUT" if server == "10.0.0.2" else "SERVFAIL"
        return "NOERROR"

    async def lookup(domain, server, timeout, recursive):
        return lookup_for(domain, server)

    # Order fixes the first resolver: index i uses RESOLVERS[i % 5].
    domains = ["r0.at", "x0.at", "b0.at", "b1.at", "t0.at", "ok.at"]
    progress = dnscheck.Progress(len(domains))
    result = asyncio.run(dnscheck.scan(domains, RESOLVERS, lookup, parallel=1, retries=1, progress=progress))
    assert result["r0.at"] == "NXDOMAIN"
    assert result["x0.at"] == "SERVFAIL"
    assert (progress.broken, progress.no_answer, progress.failed) == (3, 1, 4)
    counts = dnscheck.count_failures(result.values())
    assert counts == {dnscheck.BROKEN: progress.broken, dnscheck.NO_ANSWER: progress.no_answer}
