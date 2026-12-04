# NXwatch

NXwatch watches domain name spaces, such as every 3-letter `.at` name, and tells you when a name **becomes free** or **gets registered**. It runs as a single Docker image with a web interface, a built-in scheduler and email notifications.

It works by asking DNS, not the registry: a name whose lookup returns `NXDOMAIN` has no entry in its zone and is a **candidate** for registration. Always confirm a name with the registry or a registrar before you rely on it, since a name can be registered without being in DNS, or held in a waiting period.

## Screenshots

![Dashboard: free domains, recent changes and charts across all watches](docs/screenshots/dashboard.png)

| | |
|---|---|
| ![Domain browser on the "Became free" tab](docs/screenshots/domains.png) | ![Live view of a running scan](docs/screenshots/live-view.png) |
| **Domains:** browse free, registered and changed names, with filters and CSV export. | **Live view:** follow a running scan's lookups as they happen. |
| ![Scan settings for a watch](docs/screenshots/scan-settings.png) | ![User management](docs/screenshots/users.png) |
| **Scan settings:** domain endings, name lengths, characters, schedule and speed, with an estimate per run. | **User management:** admin and read-only users. |

<sub>Screenshots use sample data and a local test DNS server.</sub>

## Features

- **Watches:** pick domain endings (`.at`, `.co.at`, `.com`, any other), name lengths (1–7) and characters (letters, digits, hyphens), with optional patterns (`?a?a`) and excluded characters. Each watch has its own schedule (daily, weekly, cron or manual).
- **Careful scanning:** lookups rotate across your DNS resolvers, failed lookups are retried on a different resolver, and every change is confirmed by asking all resolvers before it is reported. Failed lookups never produce false alerts.
- **Scan jobs:** live progress, time left and lookup rate for the running scan, a queue, cancel buttons and a full history. Scans run one at a time.
- **Live view:** watch a running scan's lookups stream in, like `tail -f`: name, resolver, answer and response time, with filters for free, registered, broken DNS and unanswered lookups.
- **Domain browser:** free, registered, became free, newly registered and unclear names, with search, patterns, filters and CSV export.
- **Dashboard:** free domains over time and changes per day, across all watches or per watch.
- **Email:** SMTP with STARTTLS, SSL/TLS or none, with authentication. Reports after each run, warnings when scans fail, and instant alerts for names on your wanted list.
- **Users:** sign-in with admin and read-only roles, argon2id password hashing, and a random admin password on first start.
- **Dark mode:** follows your system setting, or pick System, Light or Dark at the bottom of the sidebar. The choice is remembered per browser.

## Quick start

```bash
docker run -d --name nxwatch \
  -p 8080:8080 \
  -v nxwatch-data:/data \
  -e TZ=Europe/Vienna \
  --restart unless-stopped \
  ghcr.io/schadom/nxwatch:latest
```

On the first start, NXwatch creates an `admin` account with a random password and prints it to the log:

```bash
docker logs -f nxwatch
```

Then open <http://localhost:8080>, sign in, and choose a new password when asked. Create a watch under **Scan settings** and set up email under **DNS & notifications**. The first run of a watch builds a baseline; changes are reported from the second run on.

### Docker Compose

```yaml
services:
  nxwatch:
    image: ghcr.io/schadom/nxwatch:latest
    restart: unless-stopped
    ports:
      - "8080:8080"
    volumes:
      - nxwatch-data:/data
    environment:
      TZ: Europe/Vienna

volumes:
  nxwatch-data:
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `TZ` | `UTC` | Time zone for schedules and displayed times |
| `NXWATCH_USERNAME`, `NXWATCH_PASSWORD` | empty | Optional credentials for the first admin account, used only when there are no users yet. Without them a random password is generated and logged. |
| `NXWATCH_SESSION_DAYS` | `14` | How long a sign-in stays valid |
| `NXWATCH_DATA_DIR` | `/data` | Where the SQLite database lives; mount a volume here |
| `NXWATCH_PORT` | `8080` | Port of the web server inside the container |
| `NXWATCH_FORWARDED_ALLOW_IPS` | `*` | Reverse proxies whose `X-Forwarded-*` headers are trusted. The default trusts any proxy; set your proxy's IP if the container's port is also reachable directly. |
| `NXWATCH_SCHEDULER_TICK` | `30` | Seconds between schedule checks |

Everything else, including DNS resolvers and SMTP, is set in the web UI and stored in the database.

### Users and sign-in

- **Roles:** admins can change everything; read-only users can view every page and change only their own password. Manage users under **User management** (admins only).
- **Passwords:** at least 12 characters, stored as argon2id hashes. New users can get a generated password, shown once, and can be asked to choose their own at the first sign-in.
- **Sessions:** a sign-in lasts 14 days. Changing or resetting a password signs that user out everywhere.
- **Protection:** at least one admin always remains, failed sign-ins are rate-limited, and cross-site form posts are blocked.
- **Locked out?** Reset any user's password from the command line:

  ```bash
  docker exec -it nxwatch python -m nxwatch reset-password admin
  ```

  `python -m nxwatch list-users` lists all accounts.

Upgrading from 0.1.0, which used HTTP basic auth: if `NXWATCH_USERNAME` and `NXWATCH_PASSWORD` are still set, they become the first admin account, so you can sign in as before. You can remove them afterwards.

### Behind a reverse proxy

NXwatch works behind a TLS proxy such as Nginx Proxy Manager, Traefik or Caddy. Point the proxy at port 8080 of the container. The live view uses server-sent events; NXwatch sends `X-Accel-Buffering: no` so nginx-based proxies don't buffer them. The proxy's `X-Forwarded-Proto` and `X-Forwarded-Host` headers are honoured, and all links in the UI are relative. Serve NXwatch at the root of its own host name (e.g. `nxwatch.example.com`), not under a sub-path.

## DNS resolvers

The defaults are Cloudflare (`1.1.1.1`, `1.0.0.1`), Google (`8.8.8.8`, `8.8.4.4`) and Quad9's unfiltered service (`9.9.9.10`).

- **Use unfiltered resolvers only.** Filtering resolvers such as `9.9.9.9` or `1.1.1.2` answer blocked domains with `NXDOMAIN`, which looks like a free name.
- **Confirmation needs at least three answers** in the default mode, so keep at least three resolvers enabled.
- **Mind the load.** A full 4-letter scan is about 457,000 lookups. At 10 parallel lookups that is roughly 35 per second and 3.5–4 hours. Large watches are best run weekly.
- If your network only allows certain DNS servers, list exactly those.
- A server marked **authoritative** is queried without recursion, which is useful if you can reach the name servers of the domain ending directly.

## How a scan works

1. **Scan:** every name is looked up once, with resolvers assigned round-robin.
2. **Retry:** names without a clear answer (`SERVFAIL`, timeout) are retried on the next resolver.
3. **Compare:** results are compared with the saved state. Names that still have no clear answer keep their previous status.
4. **Confirm:** every name whose status changed is checked with all enabled resolvers. By default it only counts if every resolver that answers agrees, with at least three answers. Unsure names keep their status and are checked again next run.
5. **Report:** state, history and changes are saved, and emails are sent.

Cancelling a scan discards its results, so the saved state always reflects the last complete run.

Lookups that still have no clear answer after the retry are counted in two groups on the Scan jobs page and in the report:

- **Broken DNS** (`SERVFAIL`): the resolver reached the domain's zone but couldn't resolve the name. This almost always means a registered domain whose own name servers are broken or missing, so a few percent of a scan is normal and harmless.
- **No answer** (timeouts, network errors, other response codes such as `REFUSED`): this points at the resolvers or the network. A high count means you should check your resolvers or lower the parallel lookups. The "many failed lookups" warning email only looks at this group.

## Development

```bash
pip install -r requirements-dev.txt
python -m pytest -q
NXWATCH_DATA_DIR=./data python -m nxwatch   # http://localhost:8080
```

## Releases and images

GitHub Actions runs the tests and builds a multi-architecture image (`linux/amd64`, `linux/arm64`) for every push to `main` and every `v*` tag, and publishes it to the GitHub Container Registry:

- `ghcr.io/schadom/nxwatch:latest`: the latest `main`
- `ghcr.io/schadom/nxwatch:1.2.3` and `:1.2`: from a tag `v1.2.3`
- `ghcr.io/schadom/nxwatch:sha-…`: every build

New GHCR packages are private by default. To pull without logging in, set the package to public under the repository's **Packages** settings.
