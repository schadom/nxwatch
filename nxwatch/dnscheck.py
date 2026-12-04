"""DNS lookups and the scan logic: rotation, retry, comparison and confirmation."""

import asyncio
import collections
import threading
import time
from datetime import datetime

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

DEFINITIVE = ("NOERROR", "NXDOMAIN")
FREE = "NXDOMAIN"
TAKEN = "NOERROR"

# Lookups without a clear answer fall into two groups:
#  - BROKEN: the resolver answered SERVFAIL. It reached the domain's zone but couldn't resolve it,
#    which almost always means a registered domain whose own name servers are broken or lame.
#  - NO_ANSWER: timeouts, network errors and other response codes (REFUSED, FORMERR, ...). These
#    point at the resolver or the network, not at the domain.
BROKEN = "broken"
NO_ANSWER = "no_answer"


def failure_kind(status: str):
    """BROKEN, NO_ANSWER, or None for a definitive answer."""
    if status in DEFINITIVE:
        return None
    return BROKEN if status == "SERVFAIL" else NO_ANSWER


def count_failures(statuses) -> dict:
    """{'broken': n, 'no_answer': n} for an iterable of statuses."""
    counts = {BROKEN: 0, NO_ANSWER: 0}
    for status in statuses:
        kind = failure_kind(status)
        if kind:
            counts[kind] += 1
    return counts


def split_server(server: str):
    """'1.1.1.1' or '127.0.0.1:5353' -> (host, port). Plain IPv6 addresses have no port."""
    if server.count(":") == 1:
        host, port = server.split(":")
        return host, int(port)
    if server.startswith("[") and "]:" in server:
        host, port = server[1:].split("]:")
        return host, int(port)
    return server, 53


async def query_status(domain: str, server: str, timeout: float = 3.0, recursive: bool = True) -> str:
    """Ask one server for the NS records of a domain and return the response code as text."""
    query = dns.message.make_query(domain, dns.rdatatype.NS)
    if not recursive:
        query.flags &= ~dns.flags.RD
    host, port = split_server(server)
    try:
        response = await dns.asyncquery.udp(query, host, timeout=timeout, port=port)
        if response.flags & dns.flags.TC:
            response = await dns.asyncquery.tcp(query, host, timeout=timeout, port=port)
    except dns.exception.Timeout:
        return "TIMEOUT"
    except (OSError, dns.exception.DNSException):
        return "ERROR"
    return dns.rcode.to_text(response.rcode())


LOG_SIZE = 2000  # lookups kept in memory per running scan, for the live view


class Progress:
    """Shared, thread-readable progress of one scan, with a short log of its latest lookups."""

    def __init__(self, total: int):
        self.total = total
        self.checked = 0
        self.broken = 0
        self.no_answer = 0
        self.phase = "scan"
        self.started = time.monotonic()
        self.phase_started = self.started
        self.seq = 0
        self.events = collections.deque(maxlen=LOG_SIZE)
        self.lock = threading.Lock()

    def log(self, domain: str, server: str, status: str, ms: float, detail: str = "") -> None:
        """Record one lookup for the live view (called from the scan thread)."""
        with self.lock:
            self.seq += 1
            self.events.append({
                "s": self.seq,
                "t": datetime.now().strftime("%H:%M:%S.%f")[:-3],
                "p": self.phase,
                "d": domain,
                "r": server,
                "st": status,
                "ms": round(ms),
                "x": detail,
            })

    def events_after(self, seq: int, limit: int = 500) -> list:
        """Log entries newer than `seq`; at most the latest `limit` of them."""
        with self.lock:
            if not self.events or self.events[-1]["s"] <= seq:
                return []
            newer = [e for e in self.events if e["s"] > seq]
        return newer[-limit:]

    @property
    def failed(self) -> int:
        return self.broken + self.no_answer

    def count_failure(self, status: str, step: int = 1) -> None:
        """Add (or with step=-1, remove) one failed lookup of this status."""
        kind = failure_kind(status)
        if kind == BROKEN:
            self.broken += step
        elif kind == NO_ANSWER:
            self.no_answer += step

    def set_phase(self, phase: str):
        self.phase = phase
        self.phase_started = time.monotonic()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started

    @property
    def rate(self) -> float:
        el = time.monotonic() - self.started
        return self.checked / el if el > 0 else 0.0

    @property
    def remaining(self):
        rate = self.rate
        if self.phase != "scan" or rate <= 0:
            return None
        return (self.total - self.checked) / rate


class Cancelled(Exception):
    pass


async def lookup_many(items, resolvers, lookup, parallel, timeout, progress=None, cancel=None, count_progress=True):
    """Look up (domain, resolver_index) pairs with bounded parallelism.

    `resolvers` is a list of dicts with 'address' and 'recursive'. Returns {domain: (status, resolver_index)}.
    """
    results = {}
    iterator = iter(items)

    async def worker():
        for domain, idx in iterator:
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            res = resolvers[idx]
            start = time.perf_counter()
            status = await lookup(domain, res["address"], timeout, bool(res.get("recursive", 1)))
            results[domain] = (status, idx)
            if progress is not None:
                progress.log(domain, res["address"], status, (time.perf_counter() - start) * 1000)
                if count_progress:
                    progress.checked += 1
                    progress.count_failure(status)

    workers = [asyncio.create_task(worker()) for _ in range(max(1, int(parallel)))]
    try:
        await asyncio.gather(*workers)
    except BaseException:
        for w in workers:
            w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        raise
    return results


async def scan(domains, resolvers, lookup, parallel=10, timeout=3.0, retries=1, progress=None, cancel=None):
    """Check every domain once (round-robin over resolvers), then retry failures on the next resolver.

    Returns {domain: status}.
    """
    n = len(resolvers)
    pairs = ((d, i % n) for i, d in enumerate(domains))
    raw = await lookup_many(pairs, resolvers, lookup, parallel, timeout, progress, cancel)

    for attempt in range(int(retries)):
        failed = [(d, (idx + 1 + attempt) % n) for d, (s, idx) in raw.items() if s not in DEFINITIVE]
        if not failed:
            break
        if progress is not None:
            progress.set_phase("retry")
        again = await lookup_many(failed, resolvers, lookup, parallel, timeout, progress, cancel, count_progress=False)
        for d, (s, idx) in again.items():
            old, first_idx = raw[d]
            if progress is not None:
                progress.count_failure(old, -1)
                progress.count_failure(s)
            # A definitive answer wins. A new failure replaces the old one, so the latest reason counts,
            # but keeps the first resolver index so the next retry moves on to yet another resolver.
            raw[d] = (s, idx) if s in DEFINITIVE else (s, first_idx)
    return {d: s for d, (s, _) in raw.items()}


def merge(prev: dict, scanned: dict):
    """Combine today's results with the saved state.

    Failed lookups keep their previous status. Returns (new_state, candidates), where candidates are
    names whose definitive status differs from a definitive previous status and need confirming.
    """
    new_state = {}
    candidates = []
    for domain, status in scanned.items():
        old = prev.get(domain)
        if status not in DEFINITIVE and old is not None:
            status = old
        new_state[domain] = status
        if old in DEFINITIVE and status in DEFINITIVE and status != old:
            candidates.append(domain)
    return new_state, candidates


def verdict(answers, mode: str = "all", min_agree: int = 3) -> str:
    """Decide a confirmed status from all resolvers' answers, or 'UNSURE'."""
    definitive = [a for a in answers if a in DEFINITIVE]
    if not definitive:
        return "UNSURE"
    if mode == "any":
        return definitive[0]
    if mode == "majority":
        free = definitive.count(FREE)
        taken = definitive.count(TAKEN)
        need = max(2, min_agree) if len(answers) >= 2 else 1
        if free > taken and free >= min(need, len(definitive)):
            return FREE
        if taken > free and taken >= min(need, len(definitive)):
            return TAKEN
        return "UNSURE"
    # 'all': every resolver that answered must agree, with at least min_agree clear answers.
    if len(set(definitive)) == 1 and len(definitive) >= min_agree:
        return definitive[0]
    return "UNSURE"


async def confirm(candidates, resolvers, lookup, timeout=3.0, mode="all", cancel=None, progress=None):
    """Ask every resolver about each changed name. Returns {domain: verdict}."""
    min_agree = min(3, len(resolvers))
    out = {}
    for domain in candidates:
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        start = time.perf_counter()
        answers = await asyncio.gather(
            *(lookup(domain, r["address"], timeout, bool(r.get("recursive", 1))) for r in resolvers)
        )
        out[domain] = verdict(answers, mode, min_agree)
        if progress is not None:
            counts = collections.Counter(answers)
            detail = ", ".join(f"{k} ×{v}" for k, v in counts.most_common())
            progress.log(domain, "all resolvers", out[domain], (time.perf_counter() - start) * 1000, detail)
    return out


def apply_confirmations(prev: dict, new_state: dict, confirmations: dict):
    """Write confirmed statuses into the new state; unsure names keep their previous status.

    Returns (became_free, registered, unconfirmed) as sorted lists.
    """
    became_free, registered, unconfirmed = [], [], []
    for domain, v in confirmations.items():
        if v in DEFINITIVE:
            new_state[domain] = v
        else:
            new_state[domain] = prev[domain]
            unconfirmed.append(domain)
        old, cur = prev[domain], new_state[domain]
        if old == TAKEN and cur == FREE:
            became_free.append(domain)
        elif old == FREE and cur == TAKEN:
            registered.append(domain)
    return sorted(became_free), sorted(registered), sorted(unconfirmed)
