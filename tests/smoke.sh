#!/usr/bin/env bash
# Smoke test of the built image and the bundled proxy, run the way a deployer runs them.
#
#   bash tests/smoke.sh
#
# CI runs it on every push and pull request. It is safe to run locally: it works in a
# temporary copy of this checkout, under its own compose project, image tag and ports, so it
# never touches your .env, your thehoneyproject image or your data volume.
# Ports can be changed with SMOKE_WEB_PORT, SMOKE_HTTP_PORT and SMOKE_HTTPS_PORT.
#
# "check && check || fail" below is meant: fail when either check fails.
# shellcheck disable=SC2015
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
project=honeysmoke-$$
image=thehoneyproject:smoke
web=${SMOKE_WEB_PORT:-18080}
http=${SMOKE_HTTP_PORT:-18081}
https=${SMOKE_HTTPS_PORT:-18443}

compose() { docker compose -p "$project" -f docker-compose.yml -f smoke.override.yml "$@"; }

finish() {
    status=$?
    if [ "$status" -ne 0 ]; then
        echo "--- smoke test failed; last log lines:" >&2
        compose --profile https logs --no-color --tail 40 >&2 || true
    fi
    compose --profile https down -v >/dev/null 2>&1 || true
    docker rmi -f "$image" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap finish EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# A copy of the checkout (tracked and new files; .gitignore keeps .env and data out), made
# owner-only: a checkout made under a restrictive umask once produced an image whose
# non-root user could not read its own code.
(cd "$repo" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf -) \
    | tar -xf - -C "$work"
chmod -R go-rwx "$work"
cd "$work"
cat > smoke.override.yml <<EOF
services:
  honeypot:
    image: $image
    ports: !override
      - "127.0.0.1:$web:8080"
  caddy:
    ports: !override
      - "127.0.0.1:$http:80"
      - "127.0.0.1:$https:443"
EOF

# get URL [curl options]: prints the status line's code, then the headers, then the body.
get() {
    local url=$1; shift
    curl -sk --max-time 10 -D - "$@" "$url" | tr -d '\r' || true   # no answer: checked by the caller
}
status_of() { head -1 <<<"$1" | cut -d' ' -f2; }
wait_for() {
    for _ in $(seq 1 30); do
        curl -sk --max-time 2 -o /dev/null "$@" && return 0
        sleep 1
    done
    fail "no answer from $*"
}

compose build
ok "image builds from an owner-only checkout"

docker run --rm --user "$(id -u):$(id -g)" -v "$work:/src:ro" -w /src --entrypoint python \
    "$image" -m unittest discover -s tests >/dev/null
ok "unit tests pass inside the image"

compose run --rm -T honeypot init --domain smoke.example --hostname localhost > .env \
    || fail "the container could not run 'init' (see the error above)"
grep -qE '^HONEY_SECRET=[0-9a-f]{64}$' .env || fail "init did not write a secret"
ok "init writes a .env"

compose --profile https up -d
wait_for "http://127.0.0.1:$web/"

# --- the decoy itself -------------------------------------------------------------------
hp=$(compose ps -q honeypot)
hardening=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.Config.User}} {{.HostConfig.SecurityOpt}}' "$hp")
[[ $hardening == "true [ALL] honey [no-new-privileges:true]" ]] \
    || fail "container hardening changed: $hardening"
ok "runs read-only, non-root, with no capabilities"

[ "$(docker network inspect "${project}_decoy" -f '{{.EnableIPv6}}')" = true ] \
    || fail "the containers' network has no IPv6, so every IPv6 visitor would be logged as its gateway"
ok "the containers' network has IPv6"

r=$(get "http://127.0.0.1:$web/")
[ "$(status_of "$r")" = 200 ] && grep -q '<title>' <<<"$r" || fail "/ did not return the landing page"
grep -qi '^server: nginx' <<<"$r" || fail "/ does not answer as nginx"
r=$(get "http://127.0.0.1:$web/.env")
[ "$(status_of "$r")" = 200 ] && grep -q '^API_KEY=' <<<"$r" || fail "/.env did not return the bait"
ok "serves / and /.env as nginx"

magic=$(set +o pipefail; curl -s --max-time 5 "http://127.0.0.1:$web/backup/x.sql.gz" | head -c 2 | od -An -tx1 | tr -d ' \n')
[ "$magic" = 1f8b ] || fail "the dump does not start as gzip (got '$magic')"
ok "streams a gzip dump"

stats=$(compose exec -T honeypot python /app/honeypot.py stats)
grep -q bait_env <<<"$stats" || fail "requests were not logged: $stats"
ok "logs requests to the data volume"

# --- through the bundled proxy -----------------------------------------------------------
wait_for "https://127.0.0.1:$https/"
check_proxied() {
    local label=$1 r; shift
    r=$(get "$@")
    [ "$(status_of "$r")" = 200 ] && grep -q '^API_KEY=' <<<"$r" || fail "$label: did not reach the decoy"
    grep -qi '^server: nginx' <<<"$r" || fail "$label: does not answer as nginx"
    ! grep -qi '^alt-svc' <<<"$r" || fail "$label: advertises alt-svc"
    ! grep -qi 'caddy' <<<"$(sed '/^$/q' <<<"$r")" || fail "$label: a header names Caddy"
    ok "proxy, $label: reaches the decoy as nginx"
}
check_proxied "HTTP by IP" "http://127.0.0.1:$http/.env" -H "Host: 203.0.113.5"
check_proxied "HTTPS by IP" "https://127.0.0.1:$https/.env"
check_proxied "HTTPS by hostname" "https://localhost:$https/.env"

curl -s -o /dev/null --max-time 10 -H "Host: 203.0.113.5" -H "X-Forwarded-For: 6.6.6.6" \
    "http://127.0.0.1:$http/smoke-forged-address"
sleep 1
line=$(compose exec -T honeypot grep smoke-forged-address /data/events.jsonl) || fail "proxied request not logged"
! grep -q '"ip":"6.6.6.6"' <<<"$line" || fail "a forged X-Forwarded-For was logged as the visitor"
ok "proxy overwrites a forged X-Forwarded-For"

compose stop honeypot >/dev/null 2>&1
r=$(get "http://127.0.0.1:$http/" -H "Host: 203.0.113.5")
[ "$(status_of "$r")" = 502 ] && grep -qi '^server: nginx' <<<"$r" && grep -q '<center>nginx</center>' <<<"$r" \
    || fail "with the decoy down, the proxy does not answer as nginx"
ok "proxy answers as nginx while the decoy is down"

echo "smoke test passed"
