"""End-to-end test: create a watch, run scans against a fake DNS lookup, check the pages."""

import asyncio
import threading


def run_scan_now(watch_id, truth):
    from nxwatch import db, dnscheck, scanner

    async def lookup(domain, server, timeout, recursive):
        return truth.get(domain, "NOERROR")

    with db.session() as conn:
        run_id = conn.execute(
            "INSERT INTO runs (watch_id, watch_name, trigger, status, queued_at, started_at) "
            "VALUES (?, 'test', 'manual', 'running', ?, ?)",
            (watch_id, db.now(), db.now()),
        ).lastrowid
    asyncio.run(scanner.run_scan(run_id, dnscheck.Progress(0), threading.Event(), lookup))
    return run_id


def test_full_flow(app_env):
    client = app_env
    assert client.get("/healthz").json()["status"] == "ok"
    assert "No watches yet" in client.get("/").text

    r = client.post(
        "/watches/save",
        data={"name": "Digits .at", "tlds": ["at"], "lengths": ["2"], "charsets": ["digits"],
              "freq": "manual", "parallel": "5", "timeout": "1", "retries": "1", "confirm_mode": "all", "enabled": "1"},
        follow_redirects=False,
    )
    assert r.status_code == 303 and "id=1" in r.headers["location"]

    truth = {f"{i:02d}.at": ("NXDOMAIN" if i % 3 == 0 else "NOERROR") for i in range(100)}
    run_scan_now(1, truth)  # baseline
    truth["01.at"] = "NXDOMAIN"   # became free
    truth["03.at"] = "NOERROR"    # registered
    run_id = run_scan_now(1, truth)

    from nxwatch import db

    with db.session() as conn:
        run = conn.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        assert run["status"] == "completed"
        assert run["became_free"] == 1 and run["newly_registered"] == 1
        assert run["free"] == 34
        changes = {r["domain"]: r["change"] for r in conn.execute("SELECT * FROM changes")}
    assert changes == {"01.at": "became_free", "03.at": "registered"}

    page = client.get("/").text
    assert "34" in page and "Free domains over time" in page and "<svg" in page
    assert "01.at" in client.get("/domains?tab=became_free").text
    assert "03.at" in client.get("/domains?tab=newly_registered").text
    free_page = client.get("/domains?tab=free&pattern=0?").text
    assert "00.at" in free_page and "01.at" in free_page and "30.at" not in free_page
    csv_text = client.get("/domains.csv?tab=free").text
    assert csv_text.startswith("domain,status,since,watch") and csv_text.count("\n") == 35
    assert "Completed" in client.get("/jobs").text
    assert "Became FREE (1)" in client.get(f"/runs/{run_id}/report").text
    assert client.get("/watches?id=1").status_code == 200
    assert client.get("/settings").status_code == 200


def test_no_absolute_http_links_behind_proxy(app_env):
    page = app_env.get("/", headers={"x-forwarded-proto": "https", "host": "nxwatch.example.com"}).text
    assert "http://" not in page
    assert 'href="/static/style.css' in page


def test_post_through_https_proxy_allowed(app_env):
    r = app_env.post(
        "/settings/notify",
        data={"wanted": "qty.at"},
        headers={"origin": "https://nxwatch.example.com", "host": "nxwatch.example.com", "x-forwarded-proto": "https"},
        follow_redirects=False,
    )
    assert r.status_code == 303


def test_cross_site_post_blocked(app_env):
    r = app_env.post("/settings/notify", data={}, headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_watch_validation(app_env):
    r = app_env.post("/watches/save", data={"name": "", "freq": "cron", "cron": "nope"}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_theme_assets(app_env):
    page = app_env.get("/").text
    assert 'data-theme-choice="dark"' in page and "/static/theme.js" in page
    assert "nxwatch-theme" in page  # applied before paint
    css = app_env.get("/static/style.css").text
    assert ':root[data-theme="dark"]' in css and "prefers-color-scheme: dark" in css
    assert app_env.get("/static/theme.js").status_code == 200
    login = app_env.__class__(app_env.app).get("/login").text
    assert "/static/theme.js" in login


def test_live_view_stream(app_env):
    import json

    from nxwatch import dnscheck
    from nxwatch.jobs import manager

    # A finished (or unknown) run ends the stream at once.
    r = app_env.get("/jobs/999/live")
    assert r.status_code == 200 and "event: end" in r.text
    assert r.headers["x-accel-buffering"] == "no"

    # A running scan streams its latest lookups, then ends when the scan is gone.
    prog = dnscheck.Progress(3)
    for d in ("a.at", "b.at", "c.at"):
        prog.log(d, "1.1.1.1", "NXDOMAIN", 4)
    manager.running[4242] = (prog, threading.Event())
    # End the "scan" shortly after the stream starts, so the response completes.
    timer = threading.Timer(0.3, manager.running.pop, args=(4242, None))
    timer.start()
    try:
        r = app_env.get("/jobs/4242/live?after=1")
    finally:
        timer.cancel()
        manager.running.pop(4242, None)
    data = json.loads(next(line[6:] for line in r.text.splitlines() if line.startswith("data: {\"events")))
    assert r.text.rstrip().endswith("data: {}")
    assert [e["d"] for e in data["events"]] == ["b.at", "c.at"]
    assert data["stats"]["total"] == 3

    page = app_env.get("/jobs").text
    assert 'id="live"' in page and "/static/jobs.js" in page
