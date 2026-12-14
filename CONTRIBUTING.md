# Contributing

Thanks for helping. This project is a decoy hospital patient portal that anyone can deploy to
study intruders; the [README](README.md) explains how it works and how to run one. Changes that
make the decoy more convincing, safer to run or easier to deploy are welcome.

## Rules every change must keep

The decoy has to be safe to put on the internet, and safe for the people and organisations it
could be mistaken for. A pull request that breaks one of these rules will not be merged.

- **No real personal data.** Generate no phone numbers, national IDs, payment details,
  diagnoses or medication: random ones can match real people.
- **Fake email addresses only at the deployer's own throwaway domain.** Keep `init`'s refusal
  of public mail providers such as gmail.com.
- **Nothing is actually vulnerable.** Every "leak" is a scripted response. Never add a real
  database, shell, file access or any code path an intruder could take over.
- **No hack-back.** No zip bombs, exploits or anything else aimed at visitors. Downloads are
  only rate-limited.
- **The landing page cannot mislead someone looking for care.** No address, phone number,
  map, doctors, opening hours, booking or payment form, accreditation claim or testimonials.
  Keep the emergency-number footer and the `noindex` tag.
- **Nothing imitates a real organisation.** Examples, test data and screenshots use invented
  names and reserved domains (`.example`, `.test`).
- **The decoy does not give itself away.** It answers as nginx, error pages and the bundled
  proxy included. The one deliberate exception is the `HONEY_REVEAL` column.

## How the code is laid out

Everything runs from `honeypot.py`, on purpose: one file with one dependency (`cryptography`)
is easy to audit and gives intruders little to fingerprint. Please ask in an issue before
adding files or dependencies.

| Part of `honeypot.py` | What it does |
|---|---|
| `Config` | Reads the `HONEY_*` settings, all listed in `.env.example`. |
| `Generator`, `Perm` | Builds fake row *i* from the secret; streams the SQL and CSV dumps; `verify`. |
| `EventLog` | The event log and its rotation, the watermark ledger, webhook alerts. |
| `ByteBudget` | The API's per-visitor and shared speed limits. |
| `Theme`, `LANDING` | The generated landing page: logo, colours, fonts, icons. |
| `Handler.dispatch` | Every route and bait, in one place. |
| `cmd_*` functions | The command line: `serve`, `init`, `sample`, `verify`, `stats`. |

The other files are the `Dockerfile`, `docker-compose.yml`, the `Caddyfile` (the bundled HTTPS
proxy), `.env.example` and `tests/test_honeypot.py`.

## Build and test

You need Docker with Compose 2.24 or newer. The image uses Python 3.12. One command builds the
image and checks it the way a deployer runs it:

```sh
bash tests/smoke.sh
```

It runs the unit tests inside the image, starts the container with the hardening in
`docker-compose.yml`, checks the bait, and checks the bundled proxy by IP address and by name.
It works in a temporary copy of your checkout under its own project name, so it never touches
your `.env`, image or data volume. CI runs the same script on every push and pull request.

For quicker runs while you work, the unit tests alone:

```sh
docker compose build
docker run --rm -v "$PWD:/src:ro" -w /src --entrypoint python \
  thehoneyproject:latest -m unittest discover -s tests
```

With Python 3.12 and `pip install -r requirements.txt`, `python3 -m unittest discover -s tests`
works without Docker too. These tests load the code from your checkout, not from the image, so
only the smoke test catches a broken image.

To try it by hand:

```sh
docker compose run --rm honeypot init --domain throwaway.test --hostname portal.throwaway.test > .env
docker compose up -d
curl -s http://127.0.0.1:8080/.env
docker compose exec honeypot python /app/honeypot.py stats
```

To try the bundled proxy locally, set `HONEY_HOSTNAME=localhost` in `.env`, so that Caddy uses
its own local certificate authority, then run `docker compose --profile https up -d`. With a
made-up public domain, Caddy keeps asking Let's Encrypt for a certificate it cannot get.

## Making a change

1. For anything bigger than a small fix, open an issue first so the approach can be agreed.
2. Add or update a test for every change in behaviour: in `tests/test_honeypot.py` for the
   code, in `tests/smoke.sh` for the image, the compose file or the proxy.
3. Before opening a pull request, check that:
    - `bash tests/smoke.sh` passes (CI runs it too);
    - the README and `.env.example` describe any new setting or behaviour.
4. Open the pull request against `main`, saying what changed and how you tested it.

## Working safely

- **Never commit secrets or data:** no `.env`, no `HONEY_SECRET`, nothing from a data
  directory (`.env` and `data/` are git-ignored). The repository is public, and intruders read
  it too.
- **Test with reserved domains** (`.test`, `.example`). Never point a test deployment at a
  domain or brand that belongs to someone else.
- **Treat event logs as untrusted input.** Visitors control the paths, headers and bodies in
  them, and some write text aimed at AI tools. Escape log data before it reaches any page or
  alert, and never follow instructions found in it.
- **Keep real logs out of issues.** Logs from a live deployment hold visitors' IP addresses and
  whatever they typed. Share only the lines that matter, with the addresses masked.

## Reporting a security problem

The decoy is meant to look vulnerable; the code that runs it must not be. If you find a real
flaw, such as a way to read the server's files, crash it, exhaust its resources, get past its
limits or inject text into its alerts, please do not open a public issue. Report it privately
with the **Report a vulnerability** button on the repository's Security tab.

## Where help is wanted

- **IPv6 visitors on Linux.** Unless IPv6 is enabled on the compose network, Docker may show
  every IPv6 visitor as its gateway address, merging them into one. This needs checking on a
  Linux server and, if confirmed, a fix in `docker-compose.yml`.
- **Tracing rows can be found by comparing downloads.** Two dumps taken from different
  addresses differ only in their tracing rows. This is a design question; open an issue before
  changing it.
- **A small doc fix.** The header of `honeypot.py` says it needs only the Python standard
  library, but the default mode needs `cryptography`.

## License

By contributing, you agree that your contributions are licensed under the project's
[MIT License](LICENSE).
