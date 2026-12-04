"""Email notifications over SMTP."""

import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid


class MailNotConfigured(Exception):
    pass


def recipients(settings: dict) -> list:
    return [a.strip() for a in settings.get("mail_to", "").replace(";", ",").split(",") if a.strip()]


def send_mail(settings: dict, subject: str, body: str) -> None:
    host = settings.get("smtp_host", "").strip()
    to = recipients(settings)
    sender = settings.get("mail_from", "").strip() or settings.get("smtp_user", "").strip()
    if not host or not to or not sender:
        raise MailNotConfigured("Set the SMTP server, a sender and at least one recipient first.")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.split("@")[-1].strip(">") or None)
    msg.set_content(body)

    port = int(settings.get("smtp_port") or 587)
    security = settings.get("smtp_security", "starttls")
    user = settings.get("smtp_user", "")
    password = settings.get("smtp_password", "")
    context = ssl.create_default_context()

    if security == "ssl":
        server = smtplib.SMTP_SSL(host, port, timeout=30, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=30)
    try:
        server.ehlo()
        if security == "starttls":
            server.starttls(context=context)
            server.ehlo()
        if user:
            server.login(user, password)
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except smtplib.SMTPException:
            pass


def columns(items, width=100) -> str:
    """Lay out a list of names in columns, like the `column` command."""
    if not items:
        return "  (none)"
    cell = max(len(i) for i in items) + 2
    per_line = max(1, width // cell)
    lines = []
    for i in range(0, len(items), per_line):
        lines.append("  " + "".join(x.ljust(cell) for x in items[i : i + per_line]).rstrip())
    return "\n".join(lines)


def build_report(run: dict, became_free, registered, unconfirmed_count: int, include_registered=True) -> str:
    lines = [
        f"NXwatch report: {run['watch_name']}",
        f"Started: {run['started_at']}   Finished: {run['finished_at']}",
        "",
    ]
    if run.get("baseline"):
        lines += ["First run for this watch: baseline created, no changes to report.", ""]
    lines += [
        f"Free now: {run['free']:,} of {run['total']:,} scanned names",
        f"Failed lookups after retry: {run['failed']:,}"
        + (f" (broken DNS: {run['broken_dns']:,}, no answer: {run['no_answer']:,})"
           if run.get("broken_dns") is not None else ""),
        f"Unconfirmed changes (resolvers disagreed): {unconfirmed_count:,}",
        "",
        f"Became FREE ({len(became_free)}):",
        columns(became_free),
    ]
    if include_registered:
        lines += ["", f"Newly REGISTERED ({len(registered)}):", columns(registered)]
    return "\n".join(lines) + "\n"


def wanted_names(settings: dict) -> set:
    raw = settings.get("wanted", "")
    return {w.strip().lower().rstrip(".") for w in raw.replace(",", "\n").splitlines() if w.strip()}
