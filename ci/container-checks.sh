#!/usr/bin/env bash
# Checks the built image without a Google account. Usage: ci/container-checks.sh <image>
#
# Part 1 (real agy binary): the image starts with the same hardening as docker-compose.yml,
#   /health answers with agy installed, agy runs, the process is not root, auth is enforced,
#   and with no signed-in account a task or session is refused with a clean 503.
# Part 2 (stub agy, see ci/agy-stub.sh): on Linux, cancelling a task and closing a session leave
#   no process behind, including one that left the process group with setsid.
set -euo pipefail

IMAGE="${1:?usage: $0 <image>}"
TOKEN="ci-placeholder-token-$(openssl rand -hex 16)"
AUTH=(-H "Authorization: Bearer $TOKEN")
JSON=(-H 'Content-Type: application/json')
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

harden=(--cap-drop ALL --security-opt no-new-privileges:true --pids-limit 512)

wait_health() { # <port> <jq condition>
  for _ in $(seq 1 60); do
    if body=$(curl -fsS "http://127.0.0.1:$1/health" 2>/dev/null) && echo "$body" | jq -e "$2" >/dev/null; then
      echo "$body"
      return 0
    fi
    sleep 2
  done
  return 1
}

cleanup() { docker rm -f gw gw-stub >/dev/null 2>&1 || true; }
trap cleanup EXIT

# ---------------- part 1: real agy ----------------
docker run -d --name gw "${harden[@]}" -e AGY_GATEWAY_TOKENS="$TOKEN" -p 127.0.0.1:18080:8080 "$IMAGE" >/dev/null
health=$(wait_health 18080 '.status == "ok" and .agy.installed == true') || { docker logs gw; fail "/health never reported agy installed"; }
ok "/health 200, agy installed: $(echo "$health" | jq -c .agy)"

ver=$(docker exec gw agy --version) || fail "agy --version failed in the image"
ok "agy --version inside the image: $ver"

uid=$(docker exec gw id -u)
[ "$uid" != "0" ] || fail "container runs as root"
pid1_uid=$(docker exec gw sh -c "awk '/^Uid:/{print \$2}' /proc/1/status")
gw_uid=$(docker exec gw sh -c "for p in /proc/[0-9]*; do grep -q 'dist/server.js' \$p/cmdline 2>/dev/null && awk '/^Uid:/{print \$2}' \$p/status && break; done")
[ "$gw_uid" != "0" ] && [ -n "$gw_uid" ] || fail "gateway process runs as root (uid '$gw_uid')"
ok "non-root: exec uid $uid, tini uid $pid1_uid, gateway uid $gw_uid"

code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/v1/sessions)
[ "$code" = 401 ] || fail "no token: expected 401, got $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:18080/v1/sessions?token=$TOKEN")
[ "$code" = 400 ] || fail "token in query: expected 400, got $code"
ok "auth: 401 without token, 400 for a token in the query string"

body=$(curl -s -w '\n%{http_code}' "${AUTH[@]}" "${JSON[@]}" -d '{"prompt":"hi","mode":"async"}' http://127.0.0.1:18080/v1/tasks)
[ "$(tail -1 <<<"$body")" = 503 ] && head -1 <<<"$body" | jq -e '.error == "no_account_available"' >/dev/null || fail "task without account: $body"
body=$(curl -s -w '\n%{http_code}' "${AUTH[@]}" "${JSON[@]}" -d '{}' http://127.0.0.1:18080/v1/sessions)
[ "$(tail -1 <<<"$body")" = 503 ] && head -1 <<<"$body" | jq -e '.error == "no_account_available"' >/dev/null || fail "session without account: $body"
ok "no signed-in account: task and session refused with 503 no_account_available"
docker rm -f gw >/dev/null

# ---------------- part 2: stub agy, process-tree cleanup ----------------
stub=$(mktemp -d)
cp ci/agy-stub.sh "$stub/agy"
cp test/fake-acp.mjs "$stub/fake-acp.mjs"
chmod 0755 "$stub" "$stub/agy" && chmod 0644 "$stub/fake-acp.mjs"
docker run -d --name gw-stub "${harden[@]}" -e AGY_GATEWAY_TOKENS="$TOKEN" -e AGY_BIN=/stub/agy -e TASK_ENGINE=print \
  -e SESSION_STOP_GRACE_SEC=2 -e KILL_GRACE_SEC=2 -v "$stub:/stub:ro" -p 127.0.0.1:18081:8080 "$IMAGE" >/dev/null
wait_health 18081 '.agy.installed == true' >/dev/null || { docker logs gw-stub; fail "stub container not healthy"; }
docker exec gw-stub mkdir -p /data/accounts/stub
curl -fsS "${AUTH[@]}" 'http://127.0.0.1:18081/v1/accounts?refresh=1' | jq -e '.accounts[0].loggedIn == true' >/dev/null || fail "stub account not signed in"

procs() { docker top gw-stub -eo pid,args | tail -n +2; }
until_procs() { # <grep -E pattern> <expected count op> e.g. "sleep 6(11|22|33)" 3
  for _ in $(seq 1 50); do
    n=$(procs | grep -cE "$1" || true)
    [ "$n" -ge "$2" ] && return 0
    sleep 0.2
  done
  return 1
}
gone() { # <pattern>
  for _ in $(seq 1 50); do
    procs | grep -qE "$1" || return 0
    sleep 0.2
  done
  return 1
}

# Task (print engine): cancel must kill the group and the setsid'd escapee.
id=$(curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"prompt":"wait","mode":"async"}' http://127.0.0.1:18081/v1/tasks | jq -r .id)
until_procs 'sleep 6(11|22|33)' 3 || { procs; fail "stub task did not start its processes"; }
echo "task processes before cancel:"; procs | grep -E 'sleep 6' || true
curl -fsS -X DELETE "${AUTH[@]}" "http://127.0.0.1:18081/v1/tasks/$id?keepFiles=1" | jq -e '.cancelled == true' >/dev/null || fail "task cancel failed"
gone 'sleep 6(11|22|33)' || { procs; fail "processes left after task cancel"; }
ok "task cancel: process group and setsid child all gone"

# Session (ACP): close must kill agy and the child it spawned.
sid=$(curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"text":"SPAWN SLOW"}' http://127.0.0.1:18081/v1/sessions | jq -r .id)
until_procs 'fake-acp.mjs|setInterval' 2 || { procs; fail "stub session did not start its processes"; }
echo "session processes before close:"; procs | grep -E 'fake-acp|setInterval' || true
curl -fsS -X DELETE "${AUTH[@]}" "http://127.0.0.1:18081/v1/sessions/$sid" | jq -e '.closed == true' >/dev/null || fail "session close failed"
gone 'fake-acp.mjs|setInterval' || { procs; fail "processes left after session close"; }
ok "session close: agy and its child all gone"

# Stop keeps the session; then the gateway's own shutdown (SIGTERM) must leave nothing either.
sid=$(curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"text":"SLOW"}' http://127.0.0.1:18081/v1/sessions | jq -r .id)
until_procs 'fake-acp.mjs' 1 || fail "second session did not start"
curl -fsS -X POST "${AUTH[@]}" "${JSON[@]}" -d '{}' "http://127.0.0.1:18081/v1/sessions/$sid/stop" | jq -e '.stopped == true' >/dev/null || fail "stop failed"
sleep 1
procs | grep -q 'fake-acp.mjs' || fail "stop killed the session process (it must stay)"
ok "stop: turn cancelled, agy process still there"
docker stop -t 20 gw-stub >/dev/null
logs=$(docker logs gw-stub 2>&1)
echo "$logs" | grep -q '"msg":"shutting down"' || { echo "$logs" | tail -20; fail "gateway did not shut down cleanly"; }
ok "SIGTERM: clean shutdown"
echo "all container checks passed"
