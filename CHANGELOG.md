# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There are no numbered releases yet:
everything under "Unreleased" is on `main`.

## Unreleased

### Upgrading from the initial release

- **Docker Engine 27 or newer is now required** (with Compose 2.24 or newer, as before). Older
  engines cannot create the containers' IPv6 network. The README section "`docker compose up`
  fails to create the network?" shows an override that turns IPv6 off instead.
- **Rebuild and restart:** `git pull`, then `docker compose --profile https up -d --build`
  (leave out `--profile https` if you run your own proxy). Compose recreates both containers on
  a new network called `decoy` and keeps your data volume. The old `<project>_default` network
  is left unused; `docker network prune` removes it.
- **Back up `/data/watermarks.jsonl` together with `HONEY_SECRET`.** It is created on first
  start from your existing logs, and `verify` needs it to name a visitor.
- **Scripts that read `verify` output:** a watermark match now lists its visitors under
  `visitors`, each with `token`, `served` and usually `record`, instead of a top-level `token`
  and `served`.
- **Port 80 now serves the decoy** through the bundled proxy, instead of redirecting to HTTPS.
- **Catch-all mailbox:** tracing addresses now use the `HONEY_EMAIL_DOMAINS` domains, not
  `HONEY_CANARY_DOMAIN`. With the settings `init` writes, both are the same domain and nothing
  changes. If yours differ, put the catch-all on the `HONEY_EMAIL_DOMAINS` domains.

### Changed

- Every address in a download is now unique to the visitor and day it was served to: the digits
  at the end come from that visitor's key. Two copies share every record but no address, so
  comparing them no longer shows which rows to remove. Before, about 1 row in 20,000 carried
  the tracing mark, and those rows could be found and deleted. Comparing two copies does now
  show that the addresses are personalised.
- IPv6 visitors are logged with their own address. The containers now share a named network,
  `decoy`, with IPv6 on; before, Docker relayed IPv6 visitors over IPv4, and all of them were
  logged as the network's gateway, sharing one dump slot, tracing token and API allowance.
- The bundled proxy hands every request to the decoy, whether it names the hostname, the
  server's IP address or anything else, over HTTP and HTTPS. Scanners that probe by IP address
  used to be answered by Caddy and never logged. Clients that come by IP are shown the decoy's
  certificate.
- The API is speed-limited like the downloads: `HONEY_DUMP_KBPS` per visitor, and
  `HONEY_DUMP_KBPS` × `HONEY_MAX_DUMPS` for all visitors together. Over the limit it answers 429
  with `Retry-After`, logged as `api_rate_limited`.
- `HONEY_CANARY_DOMAIN` no longer marks tracing rows, since every address is now traceable. It
  names the patients' alias domain and the domain of the revealed addresses.
- Each encrypted address gets a nonce derived from the address itself, so two visitors'
  different addresses for a row never share a nonce under the key planted for intruders.
- The copyright holder in `LICENSE` is Hefes LLC.

### Added

- `/data/watermarks.jsonl`, a never-rotated record of every tracing token handed out, so
  `verify` can name a visitor after the event log has rotated their download away.
- `tests/smoke.sh`, which builds the image and checks the running stack, including the
  container hardening and the bundled proxy. A GitHub Actions workflow runs it on every push and
  pull request.
- `CONTRIBUTING.md`, and private vulnerability reporting through the repository's Security tab.

### Fixed

- The image failed to start when built from a checkout with owner-only file permissions: its
  non-root user could not read the program.
- The bundled proxy gave the decoy away: a redirect labelled `Server: Caddy` on port 80, an
  `alt-svc: h3` header on every response (HTTP/3 is now off), and Caddy's own empty 502 while
  the decoy restarts. That is now nginx's error page, with the same `Server` header as the
  decoy (`HONEY_SERVER_HEADER`).
- The docstring of `honeypot.py` said it needs only the Python standard library; the default
  encrypted mode needs `cryptography`.

### Security

- Webhook alerts included the raw request URL, so a visitor could put mentions such as
  `@everyone` and links into the Slack or Discord channel. Alerts now use the matched path
  only, are filtered to plain characters, and tell Discord not to ping anyone.

## Initial release (2026-12-14)

First public version: a decoy hospital patient portal in one Python file and one Docker image,
serving millions of synthetic patient records with planted leaks, and logging every request.
