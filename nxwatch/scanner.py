"""Run one scan of a watch end to end: look up, compare, confirm, save and notify."""

import logging

from . import db, dnscheck, names, notify
from .dnscheck import FREE, TAKEN

log = logging.getLogger("nxwatch.scanner")

# Warn by email when more than 5% of lookups got no answer. Broken DNS (SERVFAIL) doesn't count:
# it comes from registered domains with broken name servers, not from a resolver problem.
FAILURE_WARN_SHARE = 0.05


def load_state(conn, watch_id: int) -> dict:
    return {
        r["domain"]: r["status"]
        for r in conn.execute("SELECT domain, status FROM domain_state WHERE watch_id=?", (watch_id,))
    }


def save_state(conn, watch_id: int, prev: dict, new_state: dict, at: str, baseline: bool) -> None:
    if baseline:
        conn.execute("DELETE FROM domain_state WHERE watch_id=?", (watch_id,))
        conn.executemany(
            "INSERT INTO domain_state (watch_id, domain, status, since) VALUES (?, ?, ?, ?)",
            ((watch_id, d, s, at) for d, s in new_state.items()),
        )
        return
    changed = [(watch_id, d, s, at) for d, s in new_state.items() if prev.get(d) != s]
    conn.executemany(
        "INSERT INTO domain_state (watch_id, domain, status, since) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(watch_id, domain) DO UPDATE SET status=excluded.status, since=excluded.since",
        changed,
    )
    gone = [(watch_id, d) for d in prev if d not in new_state]
    if gone:
        conn.executemany("DELETE FROM domain_state WHERE watch_id=? AND domain=?", gone)


async def run_scan(run_id: int, progress, cancel, lookup=dnscheck.query_status) -> None:
    with db.session() as conn:
        run = dict(conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone())
        watch = db.get_watch(conn, run["watch_id"])
        resolvers = db.enabled_resolvers(conn)
        settings = db.get_settings(conn)
    if watch is None:
        raise RuntimeError("The watch for this run no longer exists.")
    if not resolvers:
        raise RuntimeError("No DNS resolvers are enabled.")

    progress.total = names.count_domains(watch)
    with db.session() as conn:
        conn.execute("UPDATE runs SET total=? WHERE id=?", (progress.total, run_id))

    scanned = await dnscheck.scan(
        names.iter_domains(watch),
        resolvers,
        lookup,
        parallel=watch["parallel"],
        timeout=watch["timeout"],
        retries=watch["retries"],
        progress=progress,
        cancel=cancel,
    )
    progress.total = len(scanned)
    failures = dnscheck.count_failures(scanned.values())
    failed = failures[dnscheck.BROKEN] + failures[dnscheck.NO_ANSWER]

    with db.session() as conn:
        prev = load_state(conn, watch["id"])

    baseline = not prev
    became_free, registered, unconfirmed = [], [], []
    if baseline:
        new_state = dict(scanned)
    else:
        new_state, candidates = dnscheck.merge(prev, scanned)
        progress.set_phase("confirm")
        confirmations = await dnscheck.confirm(
            candidates, resolvers, lookup, timeout=watch["timeout"], mode=watch["confirm_mode"], cancel=cancel,
            progress=progress,
        )
        became_free, registered, unconfirmed = dnscheck.apply_confirmations(prev, new_state, confirmations)

    if cancel.is_set():
        raise dnscheck.Cancelled()

    progress.set_phase("report")
    at = db.now()
    free = sum(1 for s in new_state.values() if s == FREE)
    taken = sum(1 for s in new_state.values() if s == TAKEN)

    with db.session() as conn:
        save_state(conn, watch["id"], prev, new_state, at, baseline)
        conn.executemany(
            "INSERT INTO changes (run_id, watch_id, domain, change, at) VALUES (?, ?, ?, ?, ?)",
            [(run_id, watch["id"], d, "became_free", at) for d in became_free]
            + [(run_id, watch["id"], d, "registered", at) for d in registered],
        )
        conn.execute(
            "UPDATE runs SET status='completed', finished_at=?, total=?, free=?, registered_total=?, "
            "became_free=?, newly_registered=?, failed=?, broken_dns=?, no_answer=?, unconfirmed=?, baseline=? "
            "WHERE id=?",
            (at, len(scanned), free, taken, len(became_free), len(registered), failed,
             failures[dnscheck.BROKEN], failures[dnscheck.NO_ANSWER], len(unconfirmed), int(baseline), run_id),
        )
        run = dict(conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone())
        report = notify.build_report(
            run, became_free, registered, len(unconfirmed),
            include_registered=settings.get("notify_include_registered", "1") == "1",
        )
        conn.execute("UPDATE runs SET report=? WHERE id=?", (report, run_id))

    send_notifications(settings, run, report, became_free, registered, failures[dnscheck.NO_ANSWER])


def send_notifications(settings, run, report, became_free, registered, no_answer) -> None:
    if not settings.get("smtp_host"):
        return
    try:
        changed = bool(became_free or registered)
        every = settings.get("notify_every_run", "1") == "1"
        only_changes = settings.get("notify_only_changes", "0") == "1"
        if every and (changed or not only_changes):
            subject = f"[NXwatch] {run['watch_name']}: {len(became_free)} became free, {len(registered)} registered"
            notify.send_mail(settings, subject, report)

        wanted = notify.wanted_names(settings)
        hits = sorted(d for d in became_free if d in wanted)
        if hits:
            notify.send_mail(
                settings,
                f"[NXwatch] Wanted name free: {', '.join(hits)}",
                "These names on your wanted list just became free:\n\n"
                + "\n".join(f"  {h}" for h in hits)
                + "\n\nA free result means no DNS record. Confirm with the registry before you register.\n",
            )

        total = run["total"] or 0
        if settings.get("notify_failures", "1") == "1" and total and no_answer / total > FAILURE_WARN_SHARE:
            notify.send_mail(
                settings,
                f"[NXwatch] Many lookups without an answer in {run['watch_name']}",
                f"{no_answer:,} of {total:,} lookups got no answer after retry (timeouts or errors). "
                "Check your resolvers or lower the number of parallel lookups.\n",
            )
    except Exception as exc:  # a mail problem must not fail the scan
        log.warning("Sending notifications failed: %s", exc)


def notify_failure(run_id: int, message: str) -> None:
    with db.session() as conn:
        settings = db.get_settings(conn)
        row = conn.execute("SELECT watch_name FROM runs WHERE id=?", (run_id,)).fetchone()
    if not settings.get("smtp_host") or settings.get("notify_failures", "1") != "1":
        return
    try:
        notify.send_mail(settings, f"[NXwatch] Scan failed: {row['watch_name']}", message + "\n")
    except Exception as exc:
        log.warning("Sending failure notice failed: %s", exc)
