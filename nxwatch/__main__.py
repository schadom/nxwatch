"""Start NXwatch, or run a maintenance command.

    python -m nxwatch                          start the web server
    python -m nxwatch reset-password USERNAME  give a user a new random password
    python -m nxwatch list-users               show all users and their roles

In Docker: docker exec -it nxwatch python -m nxwatch reset-password admin
"""

import logging
import sys

import uvicorn

from . import config


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("reset-password", "list-users"):
        return command(argv)
    if argv:
        print(__doc__)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    uvicorn.run(
        "nxwatch.web:app",
        host=config.HOST,
        port=config.PORT,
        proxy_headers=True,
        forwarded_allow_ips=config.FORWARDED_ALLOW_IPS,
    )
    return 0


def command(argv):
    from . import auth, db

    db.init_schema()
    if argv[0] == "list-users":
        with db.session() as conn:
            for u in auth.list_users(conn):
                print(f"{u['username']:<32} {auth.ROLES[u['role']]}")
        return 0
    if len(argv) != 2:
        print("Usage: python -m nxwatch reset-password USERNAME")
        return 2
    try:
        password = auth.reset_password(argv[1])
    except auth.AuthError as exc:
        print(exc)
        return 1
    print(f"New password for {argv[1]}: {password}")
    print("The user is asked to choose a new one at the next sign-in. All their sessions were signed out.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
