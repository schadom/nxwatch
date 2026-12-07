"""Job queue, a single scan worker and the cron scheduler."""

import asyncio
import logging
import threading
from datetime import datetime

from croniter import croniter

from . import config, db, dnscheck, scanner

log = logging.getLogger("nxwatch.jobs")


class JobManager:
    """Runs one scan at a time so DNS load stays predictable."""

    def __init__(self):
        self.lock = threading.Lock()
        self.wakeup = threading.Condition(self.lock)
        self.queue = []  # run ids, oldest first
        self.running = {}  # run_id -> (Progress, cancel Event)
        self.stop = threading.Event()
        self.threads = []

    # Queue ----------------------------------------------------------------
    def enqueue(self, watch_id: int, trigger: str = "manual"):
        with db.session() as conn:
            watch = db.get_watch(conn, watch_id)
            if watch is None:
                return None
            busy = conn.execute(
                "SELECT id FROM runs WHERE watch_id=? AND status IN ('queued', 'running')", (watch_id,)
            ).fetchone()
            if busy:
                return busy["id"]
            cur = conn.execute(
                "INSERT INTO runs (watch_id, watch_name, trigger, status, queued_at) VALUES (?, ?, ?, 'queued', ?)",
                (watch_id, watch["name"], trigger, db.now()),
            )
            run_id = cur.lastrowid
        with self.wakeup:
            self.queue.append(run_id)
            self.wakeup.notify()
        return run_id

    def cancel(self, run_id: int) -> bool:
        with self.lock:
            if run_id in self.queue:
                self.queue.remove(run_id)
                with db.session() as conn:
                    conn.execute(
                        "UPDATE runs SET status='cancelled', finished_at=? WHERE id=?", (db.now(), run_id)
                    )
                return True
            job = self.running.get(run_id)
            if job:
                job[1].set()
                return True
        return False

    def progress(self, run_id: int):
        """The live Progress of a running scan, or None once it has finished."""
        with self.lock:
            job = self.running.get(run_id)
            return job[0] if job else None

    def snapshot(self) -> dict:
        """Progress of running jobs and the queue order, for the UI."""
        with self.lock:
            running = {
                rid: {
                    "total": p.total,
                    "checked": p.checked,
                    "failed": p.failed,
                    "broken": p.broken,
                    "no_answer": p.no_answer,
                    "phase": p.phase,
                    "elapsed": p.elapsed,
                    "rate": p.rate,
                    "remaining": p.remaining,
                    "cancelling": c.is_set(),
                }
                for rid, (p, c) in self.running.items()
            }
            return {"running": running, "queue": list(self.queue)}

    # Worker ---------------------------------------------------------------
    def _worker(self):
        while not self.stop.is_set():
            with self.wakeup:
                while not self.queue and not self.stop.is_set():
                    self.wakeup.wait(timeout=5)
                if self.stop.is_set():
                    return
                run_id = self.queue.pop(0)
                progress = dnscheck.Progress(0)
                cancel = threading.Event()
                self.running[run_id] = (progress, cancel)
            with db.session() as conn:
                conn.execute("UPDATE runs SET status='running', started_at=? WHERE id=?", (db.now(), run_id))
            try:
                asyncio.run(scanner.run_scan(run_id, progress, cancel))
            except dnscheck.Cancelled:
                with db.session() as conn:
                    conn.execute(
                        "UPDATE runs SET status='cancelled', finished_at=?, total=? WHERE id=?",
                        (db.now(), progress.total, run_id),
                    )
            except Exception as exc:
                log.exception("Scan %s failed", run_id)
                with db.session() as conn:
                    conn.execute(
                        "UPDATE runs SET status='failed', finished_at=?, error=? WHERE id=?",
                        (db.now(), str(exc), run_id),
                    )
                scanner.notify_failure(run_id, f"The scan failed: {exc}")
            finally:
                with self.lock:
                    self.running.pop(run_id, None)

    # Scheduler ------------------------------------------------------------
    def _scheduler(self):
        last = datetime.now(config.TZ)
        while not self.stop.wait(config.SCHEDULER_TICK):
            current = datetime.now(config.TZ)
            try:
                with db.session() as conn:
                    watches = db.list_watches(conn)
                for w in watches:
                    if not w["enabled"] or not w["schedule"].strip():
                        continue
                    try:
                        due = croniter(w["schedule"], last).get_next(datetime)
                    except (ValueError, KeyError):
                        continue
                    if due <= current:
                        log.info("Scheduling watch %s (%s)", w["id"], w["name"])
                        self.enqueue(w["id"], "scheduled")
            except Exception:
                log.exception("Scheduler tick failed")
            last = current

    def start(self):
        for target, name in ((self._worker, "scan-worker"), (self._scheduler, "scheduler")):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self.threads.append(t)

    def shutdown(self):
        self.stop.set()
        with self.wakeup:
            for _, cancel in self.running.values():
                cancel.set()
            self.wakeup.notify_all()


def next_run(schedule: str):
    if not schedule.strip():
        return None
    try:
        return croniter(schedule, datetime.now(config.TZ)).get_next(datetime)
    except (ValueError, KeyError):
        return None


def valid_cron(schedule: str) -> bool:
    return not schedule.strip() or croniter.is_valid(schedule)


manager = JobManager()
