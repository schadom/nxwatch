"""FastAPI web interface."""

import asyncio
import csv
import io
import ipaddress
import json
import logging
import re
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from urllib.parse import urlencode, urlparse

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, auth, charts, config, db, dnscheck, names, notify
from .jobs import manager, next_run, valid_cron

log = logging.getLogger("nxwatch.web")
BASE = Path(__file__).parent

COMMON_TLDS = ["at", "co.at", "or.at", "com", "net", "org", "de", "ch", "li", "eu", "io"]
WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
PAGE_SIZE = 100
TABS = [
    ("free", "Free"),
    ("registered", "Registered"),
    ("became_free", "Became free"),
    ("newly_registered", "Newly registered"),
    ("unknown", "No clear answer"),
]


@asynccontextmanager
async def lifespan(app):
    db.init()
    auth.ensure_admin()
    manager.start()
    yield
    manager.shutdown()


app = FastAPI(title="NXwatch", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


# Formatting helpers ---------------------------------------------------------
def fmt_int(v):
    return "—" if v is None else f"{int(v):,}"


def fmt_dt(value, with_time=True):
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(value) if isinstance(value, str) else value
    except ValueError:
        return value
    dt = dt.astimezone(config.TZ)
    today = datetime.now(config.TZ).date()
    day = "Today" if dt.date() == today else f"{dt:%b} {dt.day}"
    return f"{day}, {dt:%H:%M}" if with_time else day


def fmt_duration(seconds):
    if seconds is None:
        return "—"
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds} s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60} min"


def run_duration(run):
    if not run["started_at"] or not run["finished_at"]:
        return None
    return (datetime.fromisoformat(run["finished_at"]) - datetime.fromisoformat(run["started_at"])).total_seconds()


templates.env.filters["n"] = fmt_int
templates.env.filters["dt"] = fmt_dt
templates.env.filters["dur"] = fmt_duration
templates.env.globals["version"] = __version__


def render(request: Request, name: str, **ctx):
    snap = manager.snapshot()
    user = getattr(request.state, "user", None)
    ctx["user"] = user
    ctx["is_admin"] = bool(user and user["role"] == "admin")
    ctx["roles"] = auth.ROLES
    ctx.setdefault("active", "")
    ctx["running_count"] = len(snap["running"])
    ctx.setdefault("msg", request.query_params.get("msg", ""))
    ctx.setdefault("err", request.query_params.get("err", ""))
    return templates.TemplateResponse(request, name, ctx)


def back(path: str, **params) -> RedirectResponse:
    params = {k: v for k, v in params.items() if v not in (None, "")}
    return RedirectResponse(path + ("?" + urlencode(params) if params else ""), status_code=303)


# Security middleware ----------------------------------------------------------
PUBLIC_PATHS = {"/login", "/healthz"}
# Pages a user who must change their password can still reach.
PASSWORD_CHANGE_PATHS = {"/account", "/account/password", "/logout"}
# The only changes read-only users may make: their own password, and signing out.
READONLY_POSTS = {"/account/password", "/logout"}


def forbidden(request: Request, message: str):
    return templates.TemplateResponse(
        request, "forbidden.html",
        {"message": message, "user": getattr(request.state, "user", None), "is_admin": False,
         "roles": auth.ROLES, "running_count": 0, "active": "", "msg": "", "err": ""},
        status_code=403,
    )


def safe_next(target: str) -> str:
    """Only allow redirects to paths on this site."""
    if target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return "/"


@app.middleware("http")
async def security(request: Request, call_next):
    path = request.url.path
    request.state.user = None
    if request.method == "POST":
        # Reject cross-site form posts: Origin (or Referer) must match the host.
        source = request.headers.get("origin") or request.headers.get("referer")
        hosts = {request.headers.get("host", ""), request.headers.get("x-forwarded-host", "")}
        if source and urlparse(source).netloc not in hosts:
            return Response("Cross-site request blocked", status_code=403)

    if path in PUBLIC_PATHS or path.startswith("/static/"):
        return await call_next(request)

    token = request.cookies.get(auth.SESSION_COOKIE, "")
    with db.session() as conn:
        user = auth.session_user(conn, token)
    if user is None:
        if request.method == "GET" and not path.startswith("/api/"):
            target = path + (("?" + request.url.query) if request.url.query else "")
            query = "" if target == "/" else "?" + urlencode({"next": target})
            return RedirectResponse("/login" + query, status_code=303)
        return Response("Sign in first", status_code=401)
    request.state.user = user

    if user["must_change"] and path not in PASSWORD_CHANGE_PATHS:
        if request.method == "GET":
            return RedirectResponse("/account", status_code=303)
        return Response("Choose a new password first", status_code=403)
    if user["role"] != "admin":
        if request.method == "POST" and path not in READONLY_POSTS:
            return forbidden(request, "Your account is read-only, so you can look around but not change anything.")
        if path.startswith("/users"):
            return forbidden(request, "Only admins can manage users.")
    return await call_next(request)


def set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        auth.SESSION_COOKIE, token,
        max_age=config.SESSION_DAYS * 86400,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        path="/",
    )


# Sign in and out ---------------------------------------------------------------
def client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/"):
    with db.session() as conn:
        if auth.session_user(conn, request.cookies.get(auth.SESSION_COOKIE, "")):
            return RedirectResponse(safe_next(next), status_code=303)
    return templates.TemplateResponse(
        request, "login.html", {"next": safe_next(next), "error": "", "username": "", "err": request.query_params.get("err", "")}
    )


@app.post("/login")
async def login(request: Request):
    form = await request.form()
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    target = safe_next(str(form.get("next", "/")))
    key = client_key(request)

    def failed(message, status=200):
        return templates.TemplateResponse(
            request, "login.html", {"next": target, "error": message, "username": username, "err": ""}, status_code=status
        )

    if auth.limiter.blocked(key):
        return failed("Too many failed attempts. Wait 15 minutes, then try again.", 429)

    def check():
        with db.session() as conn:
            user = auth.authenticate(conn, username, password)
            return (user, auth.create_session(conn, user["id"])) if user else (None, None)

    user, token = await asyncio.to_thread(check)
    if user is None:
        auth.limiter.fail(key)
        log.warning("Failed sign-in for %r from %s", username, key)
        return failed("That username and password don't match.")
    auth.limiter.reset(key)
    response = RedirectResponse("/account" if user["must_change"] else target, status_code=303)
    set_session_cookie(response, request, token)
    return response


@app.post("/logout")
def logout(request: Request):
    with db.session() as conn:
        auth.end_session(conn, request.cookies.get(auth.SESSION_COOKIE, ""))
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


@app.get("/account", response_class=HTMLResponse)
def account_page(request: Request):
    return render(request, "account.html", active="account", min_length=auth.MIN_PASSWORD_LENGTH)


@app.post("/account/password")
async def account_password(request: Request):
    form = await request.form()
    user = request.state.user
    current = str(form.get("current", ""))
    new = str(form.get("new", ""))
    if new != str(form.get("confirm", "")):
        return back("/account", err="The new passwords don't match.")
    if new == current:
        return back("/account", err="Choose a password that differs from the current one.")

    def change():
        with db.session() as conn:
            if not auth.authenticate(conn, user["username"], current):
                raise auth.AuthError("Your current password is not correct.")
            auth.set_password(conn, user["id"], new)
            return auth.create_session(conn, user["id"])

    try:
        token = await asyncio.to_thread(change)
    except auth.AuthError as exc:
        return back("/account", err=str(exc))
    response = back("/", msg="Password changed. Other sessions of your account were signed out.")
    set_session_cookie(response, request, token)
    return response


# User management ----------------------------------------------------------------
def users_page_response(request: Request, new_password=None, new_password_user=None, msg=None):
    with db.session() as conn:
        users = auth.list_users(conn)
    extra = {"msg": msg} if msg else {}
    resp = render(
        request, "users.html", active="users", users=users, new_password=new_password,
        new_password_user=new_password_user, min_length=auth.MIN_PASSWORD_LENGTH, **extra,
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/users", response_class=HTMLResponse)
def users_page(request: Request):
    return users_page_response(request)


@app.post("/users/create")
async def users_create(request: Request):
    form = await request.form()
    username = str(form.get("username", ""))
    role = str(form.get("role", "readonly"))
    generate = form.get("password_mode", "generate") == "generate"
    password = auth.generate_password() if generate else str(form.get("password", ""))
    must_change = bool(form.get("must_change"))

    def create():
        with db.session() as conn:
            auth.create_user(conn, username, password, role, must_change=must_change)

    try:
        await asyncio.to_thread(create)
    except auth.AuthError as exc:
        return back("/users", err=str(exc))
    if generate:
        # Shown once on this page; never put a password into a URL.
        return users_page_response(request, new_password=password, new_password_user=username.strip(),
                                   msg=f"User {username.strip()} created.")
    return back("/users", msg=f"User {username.strip()} created.")


@app.post("/users/{user_id}/role")
async def users_role(request: Request, user_id: int):
    form = await request.form()
    try:
        with db.session() as conn:
            auth.set_role(conn, user_id, str(form.get("role", "")))
            name = auth.get_user(conn, user_id)["username"]
    except auth.AuthError as exc:
        return back("/users", err=str(exc))
    return back("/users", msg=f"{name} is now {auth.ROLES[str(form.get('role'))].lower()}.")


@app.post("/users/{user_id}/reset")
async def users_reset(request: Request, user_id: int):
    password = auth.generate_password()

    def reset():
        with db.session() as conn:
            user = auth.get_user(conn, user_id)
            if not user:
                raise auth.AuthError("That user no longer exists.")
            auth.set_password(conn, user_id, password, must_change=True)
            return user["username"]

    try:
        name = await asyncio.to_thread(reset)
    except auth.AuthError as exc:
        return back("/users", err=str(exc))
    # A reset signs the user out everywhere (for your own account, from the next page on).
    return users_page_response(request, new_password=password, new_password_user=name,
                               msg=f"Password of {name} reset.")


@app.post("/users/{user_id}/delete")
def users_delete(request: Request, user_id: int):
    if user_id == request.state.user["id"]:
        return back("/users", err="You can't delete your own account. Ask another admin to do it.")
    try:
        with db.session() as conn:
            user = auth.get_user(conn, user_id)
            auth.delete_user(conn, user_id)
    except auth.AuthError as exc:
        return back("/users", err=str(exc))
    return back("/users", msg=f"User {user['username']} deleted.")


@app.get("/healthz")
def healthz():
    return {"status": "ok", "version": __version__}


# Dashboard --------------------------------------------------------------------
def watch_counts(conn):
    return {
        r["watch_id"]: {"free": r["free"] or 0, "scanned": r["scanned"]}
        for r in conn.execute(
            "SELECT watch_id, SUM(status='NXDOMAIN') AS free, COUNT(*) AS scanned FROM domain_state GROUP BY watch_id"
        )
    }


def free_series(conn, watch_sel):
    rows = conn.execute(
        "SELECT watch_id, finished_at, free FROM runs WHERE status='completed' AND free IS NOT NULL ORDER BY finished_at"
    ).fetchall()
    if watch_sel != "all":
        rows = [r for r in rows if str(r["watch_id"]) == watch_sel]
        return [(fmt_dt(r["finished_at"], False), r["free"]) for r in rows][-30:]
    # All watches: per day, add up each watch's latest count so far.
    latest, series = {}, {}
    for r in rows:
        latest[r["watch_id"]] = r["free"]
        series[fmt_dt(r["finished_at"], False)] = sum(latest.values())
    return list(series.items())[-30:]


def change_series(conn, watch_sel):
    sql = (
        "SELECT finished_at, became_free, newly_registered FROM runs "
        "WHERE status='completed' AND baseline=0"
    )
    args = ()
    if watch_sel != "all":
        sql += " AND watch_id=?"
        args = (watch_sel,)
    per_day = {}
    for r in conn.execute(sql + " ORDER BY finished_at", args):
        key = fmt_dt(r["finished_at"], False)
        a, b = per_day.get(key, (0, 0))
        per_day[key] = (a + (r["became_free"] or 0), b + (r["newly_registered"] or 0))
    return [(k, a, b) for k, (a, b) in list(per_day.items())[-12:]]


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, chart_watch: str = "all"):
    with db.session() as conn:
        watches = db.list_watches(conn)
        counts = watch_counts(conn)
        last_runs = {}
        for r in conn.execute(
            "SELECT * FROM runs WHERE id IN (SELECT MAX(id) FROM runs WHERE status IN ('completed','failed','cancelled') GROUP BY watch_id)"
        ):
            last_runs[r["watch_id"]] = dict(r)
        changes = [
            dict(r)
            for r in conn.execute(
                "SELECT c.domain, c.change, c.at, w.name AS watch FROM changes c "
                "LEFT JOIN watches w ON w.id = c.watch_id ORDER BY c.id DESC LIMIT 10"
            )
        ]
        line = free_series(conn, chart_watch)
        bars = change_series(conn, chart_watch)

    free_total = sum(c["free"] for c in counts.values())
    scanned_total = sum(c["scanned"] for c in counts.values())
    last_completed = [r for r in last_runs.values() if r["status"] == "completed"]
    for w in watches:
        w["counts"] = counts.get(w["id"])
        w["last"] = last_runs.get(w["id"])
        w["last_duration"] = run_duration(w["last"]) if w["last"] else None
        w["next"] = next_run(w["schedule"]) if w["enabled"] else None
        w["size"] = names.count_domains(w)
    nexts = [w["next"] for w in watches if w["next"]]
    chart_name = "all watches" if chart_watch == "all" else next(
        (w["name"] for w in watches if str(w["id"]) == chart_watch), "watch"
    )
    return render(
        request,
        "dashboard.html",
        active="dashboard",
        watches=watches,
        free_total=free_total,
        scanned_total=scanned_total,
        became_free=sum(r["became_free"] or 0 for r in last_completed),
        newly_registered=sum(r["newly_registered"] or 0 for r in last_completed),
        active_watches=sum(1 for w in watches if w["enabled"]),
        next_run=min(nexts) if nexts else None,
        changes=changes,
        chart_watch=chart_watch,
        line_svg=charts.line_chart(line, f"Free domains over time, {chart_name}"),
        bar_svg=charts.bar_chart(bars, f"Names that became free or were registered per day, {chart_name}"),
    )


# Domains ----------------------------------------------------------------------
def domain_filters(watch, q, pattern, hide_qxj):
    where, args = [], []
    if watch != "all":
        where.append("watch_id=?")
        args.append(int(watch))
    if q:
        where.append("instr(domain, ?) > 0")
        args.append(q.lower().strip())
    if pattern:
        where.append("substr(domain, 1, instr(domain, '.') - 1) GLOB ?")
        args.append(pattern.lower().strip())
    if hide_qxj:
        where.append("NOT (substr(domain, 1, instr(domain, '.') - 1) GLOB '*[qxj]*')")
    return where, args


def domain_query(tab, watch, q, pattern, since, hide_qxj):
    where, args = domain_filters(watch, q, pattern, hide_qxj)
    if tab in ("free", "registered", "unknown"):
        cond = {
            "free": "status='NXDOMAIN'",
            "registered": "status='NOERROR'",
            "unknown": "status NOT IN ('NXDOMAIN','NOERROR')",
        }[tab]
        sql_where = " AND ".join([cond] + where)
        base = (
            "SELECT ds.domain, ds.status, ds.since, w.name AS watch FROM domain_state ds "
            f"LEFT JOIN watches w ON w.id = ds.watch_id WHERE {sql_where}"
        )
        return base, args, "ds.domain", f"SELECT COUNT(*) FROM domain_state WHERE {sql_where}"
    change = "became_free" if tab == "became_free" else "registered"
    w = ["change=?"] + where
    a = [change] + args
    if since:
        w.append("at >= ?")
        a.append(since)
    sql_where = " AND ".join(w)
    base = (
        "SELECT c.domain, c.change AS status, c.at AS since, wt.name AS watch FROM changes c "
        f"LEFT JOIN watches wt ON wt.id = c.watch_id WHERE {sql_where}"
    )
    return base, a, "c.id DESC", f"SELECT COUNT(*) FROM changes WHERE {sql_where}"


@app.get("/domains", response_class=HTMLResponse)
def domains(request: Request, watch: str = "all", tab: str = "free", q: str = "", pattern: str = "",
            since: str = "", hide_qxj: str = "", page: int = 1):
    if tab not in dict(TABS):
        tab = "free"
    page = max(1, page)
    with db.session() as conn:
        watches = db.list_watches(conn)
        if watch != "all" and not any(str(w["id"]) == watch for w in watches):
            watch = "all"
        counts = {}
        for key, _ in TABS:
            _, args, _, count_sql = domain_query(key, watch, q, pattern, since, hide_qxj)
            counts[key] = conn.execute(count_sql, args).fetchone()[0]
        base, args, order, _ = domain_query(tab, watch, q, pattern, since, hide_qxj)
        rows = [
            dict(r)
            for r in conn.execute(f"{base} ORDER BY {order} LIMIT ? OFFSET ?", args + [PAGE_SIZE, (page - 1) * PAGE_SIZE])
        ]
        swhere, sargs = (["watch_id=?"], [int(watch)]) if watch != "all" else ([], [])
        sw = ("WHERE " + " AND ".join(swhere)) if swhere else ""
        summary = conn.execute(
            f"SELECT SUM(status='NXDOMAIN') AS free, COUNT(*) AS scanned FROM domain_state {sw}", sargs
        ).fetchone()
    params = {"watch": watch, "tab": tab, "q": q, "pattern": pattern, "since": since, "hide_qxj": hide_qxj}
    total = counts[tab]
    return render(
        request,
        "domains.html",
        active="domains",
        watches=watches,
        tabs=[(k, label, counts[k]) for k, label in TABS],
        rows=rows,
        p=params,
        page=page,
        pages=max(1, -(-total // PAGE_SIZE)),
        total=total,
        first=(page - 1) * PAGE_SIZE + 1 if total else 0,
        last=min(page * PAGE_SIZE, total),
        summary_free=summary["free"] or 0,
        summary_scanned=summary["scanned"] or 0,
        qs=lambda **kw: urlencode({**params, **kw}),
    )


@app.get("/domains.csv")
def domains_csv(watch: str = "all", tab: str = "free", q: str = "", pattern: str = "", since: str = "", hide_qxj: str = ""):
    if tab not in dict(TABS):
        tab = "free"
    if watch != "all" and not watch.isdigit():
        watch = "all"
    base, args, order, _ = domain_query(tab, watch, q, pattern, since, hide_qxj)

    def generate():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["domain", "status", "since", "watch"])
        with db.session() as conn:
            for r in conn.execute(f"{base} ORDER BY {order}", args):
                writer.writerow([r["domain"], r["status"], r["since"], r["watch"]])
                if buf.tell() > 65536:
                    yield buf.getvalue()
                    buf.seek(0)
                    buf.truncate()
        yield buf.getvalue()

    return StreamingResponse(
        generate(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="nxwatch-{tab}.csv"'}
    )


# Jobs -------------------------------------------------------------------------
PHASES = [("scan", "Scan"), ("retry", "Retry failed"), ("confirm", "Confirm changes"), ("report", "Report and email")]


@app.get("/jobs", response_class=HTMLResponse)
def jobs_page(request: Request):
    snap = manager.snapshot()
    with db.session() as conn:
        watches = db.list_watches(conn)
        active = {r["id"]: dict(r) for r in conn.execute("SELECT * FROM runs WHERE status IN ('queued','running')")}
        history = [dict(r) for r in conn.execute(
            "SELECT * FROM runs WHERE status NOT IN ('queued','running') ORDER BY id DESC LIMIT 100"
        )]
    running = []
    for rid, prog in snap["running"].items():
        run = active.get(rid)
        if not run:
            continue
        total = prog["total"] or 0
        pct = (prog["checked"] / total * 100) if total else 0
        phase_idx = [k for k, _ in PHASES].index(prog["phase"]) if prog["phase"] in dict(PHASES) else 0
        running.append({
            **run, **prog, "pct": pct,
            "steps": [(label, "done" if i < phase_idx else "now" if i == phase_idx else "todo") for i, (_, label) in enumerate(PHASES)],
            "expected": (prog["elapsed"] + prog["remaining"]) if prog["remaining"] is not None else None,
        })
    queued = [active[r] for r in snap["queue"] if r in active]
    for h in history:
        h["duration"] = run_duration(h)
    return render(request, "jobs.html", active="jobs", running=running, queued=queued, history=history,
                  watches=watches, live_reload=bool(running or queued))


@app.get("/api/jobs")
def api_jobs():
    return JSONResponse(manager.snapshot())


LIVE_TICK = 0.5  # seconds between live-view updates


def live_stats(prog) -> dict:
    return {
        "checked": prog.checked,
        "total": prog.total,
        "failed": prog.failed,
        "broken": prog.broken,
        "no_answer": prog.no_answer,
        "phase": prog.phase,
        "rate": round(prog.rate, 1),
        "elapsed": fmt_duration(prog.elapsed),
        "remaining": fmt_duration(prog.remaining) if prog.remaining is not None else None,
    }


@app.get("/jobs/{run_id}/live")
async def jobs_live(request: Request, run_id: int, after: int = 0):
    """Server-sent events: the latest lookups of a running scan, like `tail -f`."""
    last_id = request.headers.get("last-event-id", "")
    last = int(last_id) if last_id.isdigit() else max(0, after)

    async def stream():
        nonlocal last
        yield "retry: 3000\n\n"
        while True:
            if await request.is_disconnected():
                return
            prog = manager.progress(run_id)
            if prog is None:
                yield "event: end\ndata: {}\n\n"
                return
            events = prog.events_after(last)
            if events:
                last = events[-1]["s"]
            payload = json.dumps({"events": events, "stats": live_stats(prog)}, separators=(",", ":"))
            yield f"id: {last}\ndata: {payload}\n\n"
            await asyncio.sleep(LIVE_TICK)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        # X-Accel-Buffering stops nginx-based proxies (e.g. Nginx Proxy Manager) from buffering the stream.
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/jobs/start")
async def jobs_start(request: Request):
    form = await request.form()
    watch_id = form.get("watch_id", "")
    if not str(watch_id).isdigit():
        return back("/jobs", err="Choose a watch to scan.")
    run_id = manager.enqueue(int(watch_id), "manual")
    if run_id is None:
        return back("/jobs", err="That watch no longer exists.")
    return back("/jobs", msg="Scan queued.")


@app.post("/jobs/{run_id}/cancel")
def jobs_cancel(run_id: int):
    if manager.cancel(run_id):
        return back("/jobs", msg="Cancelling the scan. Saved results stay as they were after the last complete run.")
    return back("/jobs", err="That scan is no longer running.")


@app.get("/runs/{run_id}/report", response_class=PlainTextResponse)
def run_report(run_id: int):
    with db.session() as conn:
        row = conn.execute("SELECT report, error, status FROM runs WHERE id=?", (run_id,)).fetchone()
    if not row:
        return PlainTextResponse("No such run.", status_code=404)
    return row["report"] or row["error"] or f"No report for this run (status: {row['status']})."


# Watches ----------------------------------------------------------------------
def describe_schedule(schedule: str):
    """Map a cron expression back to the simple form fields."""
    s = schedule.strip()
    if not s:
        return {"freq": "manual", "time": "01:30", "weekday": "0", "cron": ""}
    parts = s.split()
    if len(parts) == 5 and parts[0].isdigit() and parts[1].isdigit() and parts[2:4] == ["*", "*"]:
        t = f"{int(parts[1]):02d}:{int(parts[0]):02d}"
        if parts[4] == "*":
            return {"freq": "daily", "time": t, "weekday": "0", "cron": s}
        if parts[4].isdigit():
            return {"freq": "weekly", "time": t, "weekday": parts[4], "cron": s}
    return {"freq": "cron", "time": "01:30", "weekday": "0", "cron": s}


def schedule_label(schedule: str) -> str:
    d = describe_schedule(schedule)
    if d["freq"] == "manual":
        return "Manual only"
    if d["freq"] == "daily":
        return f"Daily at {d['time']}"
    if d["freq"] == "weekly":
        return f"{WEEKDAYS[int(d['weekday']) % 7]}s at {d['time']}"
    return f"Cron: {d['cron']}"


templates.env.globals["schedule_label"] = schedule_label


def summary_line(w) -> str:
    lengths = sorted(w["lengths"])
    if not lengths:
        ltxt = "no lengths"
    elif lengths == list(range(lengths[0], lengths[-1] + 1)) and len(lengths) > 1:
        ltxt = f"{lengths[0]}–{lengths[-1]} characters"
    else:
        ltxt = ", ".join(map(str, lengths)) + (" character" if lengths == [1] else " characters")
    sets = {"letters": "a–z", "digits": "0–9", "hyphen": "-"}
    chars = ", ".join(sets[c] for c in ("letters", "digits", "hyphen") if c in w["charsets"])
    tlds = " ".join("." + t for t in w["tlds"])
    return f"{tlds} · {ltxt} · {chars}"


templates.env.globals["summary_line"] = summary_line


@app.get("/watches", response_class=HTMLResponse)
def watches_page(request: Request, id: str = ""):
    with db.session() as conn:
        watches = db.list_watches(conn)
    current = None
    if id == "new" or not watches:
        current = {
            "id": None, "name": "", "tlds": ["at"], "lengths": [3], "charsets": ["letters"],
            "include_pattern": "", "exclude_chars": "", "schedule": "30 1 * * *", "enabled": True,
            "parallel": 10, "timeout": 3.0, "retries": 1, "confirm_mode": "all",
        }
    else:
        current = next((w for w in watches if str(w["id"]) == id), watches[0])
    for w in watches:
        w["size"] = names.count_domains(w)
    extra_tlds = [t for t in current["tlds"] if t not in COMMON_TLDS]
    return render(
        request,
        "watches.html",
        active="watches",
        watches=watches,
        w=current,
        sched=describe_schedule(current["schedule"]),
        common_tlds=COMMON_TLDS,
        extra_tlds=", ".join("." + t for t in extra_tlds),
        weekdays=WEEKDAYS,
        size=names.count_domains(current) if current["tlds"] else 0,
    )


TLD_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")


@app.post("/watches/save")
async def watches_save(request: Request):
    form = await request.form()
    wid = form.get("id", "")
    name = str(form.get("name", "")).strip()
    tlds = [t.strip().lower().lstrip(".") for t in form.getlist("tlds")]
    tlds += [t.strip().lower().lstrip(".") for t in str(form.get("extra_tlds", "")).replace(";", ",").split(",") if t.strip()]
    tlds = list(dict.fromkeys(t for t in tlds if t))
    bad = [t for t in tlds if not TLD_RE.match(t)]
    lengths = sorted({int(n) for n in form.getlist("lengths") if str(n).isdigit() and 1 <= int(n) <= names.MAX_LENGTH})
    charsets = [c for c in ("letters", "digits", "hyphen") if c in form.getlist("charsets")]

    freq = form.get("freq", "daily")
    hh, _, mm = str(form.get("time", "01:30")).partition(":")
    hh = int(hh) if hh.isdigit() else 1
    mm = int(mm) if mm.isdigit() else 30
    if freq == "manual":
        schedule = ""
    elif freq == "weekly":
        schedule = f"{mm} {hh} * * {int(form.get('weekday', '0')) % 7}"
    elif freq == "cron":
        schedule = str(form.get("cron", "")).strip()
    else:
        schedule = f"{mm} {hh} * * *"

    errors = []
    if not name:
        errors.append("Give the watch a name.")
    if not tlds:
        errors.append("Choose at least one domain ending.")
    if bad:
        errors.append("Not a valid domain ending: " + ", ".join(bad))
    if not lengths:
        errors.append("Choose at least one name length.")
    if not ({"letters", "digits"} & set(charsets)):
        errors.append("Choose letters, digits or both.")
    if not valid_cron(schedule):
        errors.append("The cron expression is not valid.")
    if errors:
        return back("/watches", id=wid or "new", err=" ".join(errors))

    values = {
        "name": name,
        "tlds": json.dumps(tlds),
        "lengths": json.dumps(lengths),
        "charsets": json.dumps(charsets),
        "include_pattern": str(form.get("include_pattern", "")).strip().lower(),
        "exclude_chars": str(form.get("exclude_chars", "")).strip().lower(),
        "schedule": schedule,
        "enabled": 1 if form.get("enabled") else 0,
        "parallel": max(1, min(100, int(form.get("parallel", 10) or 10))),
        "timeout": max(0.5, min(30.0, float(form.get("timeout", 3) or 3))),
        "retries": max(0, min(3, int(form.get("retries", 1) or 0))),
        "confirm_mode": form.get("confirm_mode", "all") if form.get("confirm_mode") in ("all", "majority", "any") else "all",
    }
    with db.session() as conn:
        if wid and str(wid).isdigit():
            old = db.get_watch(conn, int(wid))
            sets = ", ".join(f"{k}=?" for k in values)
            conn.execute(f"UPDATE watches SET {sets} WHERE id=?", list(values.values()) + [int(wid)])
            new_id = int(wid)
            if old and (old["tlds"] != tlds or old["lengths"] != lengths or old["charsets"] != charsets):
                msg = "Watch saved. Its names changed, so the next run builds a new baseline for added names."
            else:
                msg = "Watch saved."
        else:
            values["created_at"] = db.now()
            cols = ", ".join(values)
            marks = ", ".join("?" for _ in values)
            new_id = conn.execute(f"INSERT INTO watches ({cols}) VALUES ({marks})", list(values.values())).lastrowid
            msg = "Watch created. Its first run builds the baseline."
    return back("/watches", id=new_id, msg=msg)


@app.post("/watches/{watch_id}/delete")
def watches_delete(watch_id: int):
    with db.session() as conn:
        busy = conn.execute(
            "SELECT 1 FROM runs WHERE watch_id=? AND status IN ('queued','running')", (watch_id,)
        ).fetchone()
        if busy:
            return back("/watches", id=watch_id, err="Cancel the running or queued scan of this watch first.")
        conn.execute("DELETE FROM domain_state WHERE watch_id=?", (watch_id,))
        conn.execute("DELETE FROM changes WHERE watch_id=?", (watch_id,))
        conn.execute("DELETE FROM watches WHERE id=?", (watch_id,))
    return back("/watches", msg="Watch deleted, with its saved results.")


@app.post("/watches/{watch_id}/run")
def watches_run(watch_id: int):
    if manager.enqueue(watch_id, "manual") is None:
        return back("/watches", err="That watch no longer exists.")
    return back("/jobs", msg="Scan queued.")


# Settings ---------------------------------------------------------------------
def valid_server(address: str) -> bool:
    host, port = dnscheck.split_server(address)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return 0 < port < 65536


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    with db.session() as conn:
        resolvers = [dict(r) for r in conn.execute("SELECT * FROM resolvers ORDER BY id")]
        settings = db.get_settings(conn)
    return render(request, "settings.html", active="settings", resolvers=resolvers, s=settings,
                  has_password=bool(settings.get("smtp_password")))


@app.post("/settings/resolvers/add")
async def resolvers_add(request: Request):
    form = await request.form()
    address = str(form.get("address", "")).strip()
    if not valid_server(address):
        return back("/settings", err="Enter an IP address, optionally with a port (e.g. 9.9.9.10 or 127.0.0.1:5353).")
    with db.session() as conn:
        try:
            conn.execute(
                "INSERT INTO resolvers (address, provider, recursive) VALUES (?, ?, ?)",
                (address, str(form.get("provider", "")).strip(), 0 if form.get("mode") == "authoritative" else 1),
            )
        except Exception:
            return back("/settings", err="That resolver is already in the list.")
    await test_resolvers()
    return back("/settings", msg=f"Added {address}.")


@app.post("/settings/resolvers/{rid}/toggle")
def resolvers_toggle(rid: int):
    with db.session() as conn:
        conn.execute("UPDATE resolvers SET enabled = 1 - enabled WHERE id=?", (rid,))
    return back("/settings")


@app.post("/settings/resolvers/{rid}/delete")
def resolvers_delete(rid: int):
    with db.session() as conn:
        conn.execute("DELETE FROM resolvers WHERE id=?", (rid,))
    return back("/settings", msg="Resolver removed.")


async def test_resolvers():
    """Check each resolver answers a lookup for a name that certainly exists."""
    with db.session() as conn:
        resolvers = [dict(r) for r in conn.execute("SELECT * FROM resolvers")]

    async def one(r):
        start = time.perf_counter()
        name = "example.com" if r["recursive"] else "."
        status = await dnscheck.query_status(name, r["address"], 3.0, bool(r["recursive"]))
        return r["id"], status, (time.perf_counter() - start) * 1000

    results = await asyncio.gather(*(one(r) for r in resolvers))
    with db.session() as conn:
        for rid, status, ms in results:
            label = "Working" if status in ("NOERROR", "NXDOMAIN") else ("No answer" if status == "TIMEOUT" else status)
            conn.execute(
                "UPDATE resolvers SET last_test=?, last_result=?, last_ms=? WHERE id=?",
                (db.now(), label, round(ms) if label == "Working" else None, rid),
            )


@app.post("/settings/resolvers/test")
async def resolvers_test():
    await test_resolvers()
    return back("/settings", msg="Resolvers tested.")


@app.post("/settings/smtp")
async def settings_smtp(request: Request):
    form = await request.form()
    values = {
        "smtp_host": str(form.get("smtp_host", "")).strip(),
        "smtp_port": str(form.get("smtp_port", "587")).strip() or "587",
        "smtp_security": form.get("smtp_security", "starttls") if form.get("smtp_security") in ("starttls", "ssl", "none") else "starttls",
        "smtp_user": str(form.get("smtp_user", "")).strip(),
        "mail_from": str(form.get("mail_from", "")).strip(),
        "mail_to": str(form.get("mail_to", "")).strip(),
    }
    if not values["smtp_port"].isdigit():
        return back("/settings", err="The port must be a number.")
    password = str(form.get("smtp_password", ""))
    if password:
        values["smtp_password"] = password
    if form.get("clear_password"):
        values["smtp_password"] = ""
    with db.session() as conn:
        db.set_settings(conn, values)
    if form.get("action") == "test":
        return await smtp_test()
    return back("/settings", msg="Email settings saved.")


async def smtp_test():
    with db.session() as conn:
        settings = db.get_settings(conn)
    try:
        await asyncio.to_thread(
            notify.send_mail, settings, "[NXwatch] Test email",
            "This is a test email from NXwatch. Your SMTP settings work.\n",
        )
    except Exception as exc:
        return back("/settings", err=f"Test email failed: {exc}")
    with db.session() as conn:
        db.set_settings(conn, {"last_test_mail": db.now()})
    return back("/settings", msg="Test email sent.")


@app.post("/settings/notify")
async def settings_notify(request: Request):
    form = await request.form()
    values = {k: "1" if form.get(k) else "0" for k in (
        "notify_every_run", "notify_only_changes", "notify_include_registered", "notify_failures"
    )}
    values["wanted"] = str(form.get("wanted", "")).strip()
    with db.session() as conn:
        db.set_settings(conn, values)
    return back("/settings", msg="Notification settings saved.")
