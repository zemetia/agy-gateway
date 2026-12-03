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
ZTOKEN="ci-zemetia-placeholder-$(openssl rand -hex 16)"
ATOKEN="ci-admin-placeholder-$(openssl rand -hex 16)"
AUTH=(-H "Authorization: Bearer $TOKEN")
ZAUTH=(-H "Authorization: Bearer $ZTOKEN")
ADM_AUTH=(-H "Authorization: Bearer $ATOKEN")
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
cp test/fake-acp.mjs test/fake-agy-login.mjs test/fake-agy-log.mjs "$stub/"
chmod 0755 "$stub" "$stub/agy" && chmod 0644 "$stub"/*.mjs
docker run -d --name gw-stub "${harden[@]}" -e AGY_GATEWAY_TOKENS="zemetiash:$ZTOKEN,$TOKEN" -e AGY_ADMIN_TOKENS="$ATOKEN" -e AGY_BIN=/stub/agy -e TASK_ENGINE=print \
  -e SESSION_STOP_GRACE_SEC=2 -e KILL_GRACE_SEC=2 -v "$stub:/stub:ro" -p 127.0.0.1:18081:8080 "$IMAGE" >/dev/null
wait_health 18081 '.agy.installed == true' >/dev/null || { docker logs gw-stub; fail "stub container not healthy"; }
G=http://127.0.0.1:18081
acct() { curl -fsS "${AUTH[@]}" "$G/v1/accounts?refresh=1" | jq -c ".accounts[] | select(.id == \"$1\")"; }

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

# ---- login 1: import a login made on another computer (tools/push-login.mjs -> PUT credential)
fakecred=$(mktemp)
cat >"$fakecred" <<'JSON'
{"token":{"access_token":"ya29.ci-placeholder-access","token_type":"Bearer","refresh_token":"1//0ci-placeholder-refresh-token","expiry":"2030-01-01T00:00:00Z","expires_in":3599},"auth_method":"personal","id_token_email":"ci.owner@example.com"}
JSON
out=$(AGY_GATEWAY_URL=$G AGY_GATEWAY_TOKEN=$TOKEN node tools/push-login.mjs stub --from-file "$fakecred" --label "CI import")
echo "$out"
echo "$out" | grep -q 'placeholder' && fail "push-login printed the credential"
acct stub | jq -e '.loggedIn == true and .email == "ci.owner@example.com" and .label == "CI import"' >/dev/null || fail "imported account not signed in: $(acct stub)"
mode=$(docker exec gw-stub stat -c '%a %U' /data/accounts/stub/.gemini/antigravity-cli/antigravity-oauth-token)
[ "$mode" = "600 node" ] || fail "credential file mode/owner is '$mode'"
docker logs gw-stub 2>&1 | grep -q 'placeholder' && fail "credential value in the gateway log"
ok "import over the API: signed in with the e-mail from the credential, file 0600, nothing echoed or logged"

# ---- login 2: import through docker exec (no reachable port): push-login --stdout | import-login
node tools/push-login.mjs viaexec --from-file "$fakecred" --stdout | docker exec -i gw-stub import-login viaexec
acct viaexec | jq -e '.loggedIn == true and .email == "ci.owner@example.com"' >/dev/null || fail "import-login account not signed in"
ok "import through docker exec: signed in"

# ---- login 3: sign-in over the API (URL + code), as agy acp --login does it
curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"id":"dev","label":"device"}' $G/v1/accounts >/dev/null
st=$(curl -fsS -X POST "${AUTH[@]}" $G/v1/accounts/dev/login)
echo "$st" | jq -e '.status == "waiting_for_code" and (.url | startswith("https://accounts.google.com/o/oauth2/auth?")) and .codeUrl == "/v1/accounts/dev/login/code"' >/dev/null || fail "login start: $st"
procs | grep -q fake-agy-login || fail "no login process running"
[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST "${AUTH[@]}" $G/v1/accounts/dev/login)" = 409 ] || fail "second concurrent login not refused"
curl -fsS -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"code":"WRONG"}' $G/v1/accounts/dev/login/code | jq -e '.status == "failed"' >/dev/null || fail "wrong code not refused"
curl -fsS -X POST "${AUTH[@]}" $G/v1/accounts/dev/login | jq -e '.status == "waiting_for_code"' >/dev/null || fail "restart login"
curl -fsS -X POST "${AUTH[@]}" "${JSON[@]}" -d '{"code":"4/GOOD-code"}' $G/v1/accounts/dev/login/code | jq -e '.status == "succeeded" and .account.loggedIn == true and .account.email == "signed.in@example.com"' >/dev/null || fail "login with code failed"
gone 'fake-agy-login' || { procs; fail "login process left behind"; }
ok "sign-in over the API: URL, 409 for a second one, wrong code refused, good code signs in, no process left"

# ---- logout
curl -fsS -X DELETE "${AUTH[@]}" $G/v1/accounts/viaexec/credential | jq -e '.loggedIn == false and .removed == true' >/dev/null || fail "logout"
docker exec gw-stub test ! -e /data/accounts/viaexec/.gemini/antigravity-cli/antigravity-oauth-token || fail "credential still there after logout"
ok "logout removes the credential"

# ---- admin MCP API: default empty, app token 403, add + secret masked + survives restart
[ "$(curl -s -o /dev/null -w '%{http_code}' "${ZAUTH[@]}" "$G/v1/admin/mcp-servers")" = 403 ] || fail "app token was not rejected on admin route"
curl -fsS "${ADM_AUTH[@]}" "$G/v1/admin/mcp-servers" | jq -e '.servers == []' >/dev/null || fail "expected no MCP servers by default"
mcp_add=$(curl -fsS -X POST "${ADM_AUTH[@]}" "${JSON[@]}" -d '{"name":"ci-mcp","type":"http","url":"https://mcp.example.com/mcp","bearerToken":"ci-mcp-secret-placeholder-1234"}' "$G/v1/admin/mcp-servers")
echo "$mcp_add" | grep -q 'ci-mcp-secret-placeholder' && fail "admin API echoed raw MCP bearerToken"
echo "$mcp_add" | jq -e '.server.name == "ci-mcp" and .server.headers.Authorization == "[REDACTED]" and .server.bearerConfigured == true' >/dev/null || fail "unexpected add response: $mcp_add"
docker logs gw-stub 2>&1 | grep -q 'ci-mcp-secret-placeholder' && fail "MCP secret leaked to gateway logs"

# ---- a restart keeps the logins and runtime MCP servers (volume-less container: same container, restarted)
docker restart -t 20 gw-stub >/dev/null
wait_health 18081 '.agy.installed == true' >/dev/null || fail "not healthy after restart"
acct stub | jq -e '.loggedIn == true' >/dev/null || fail "login lost after restart"
acct dev | jq -e '.loggedIn == true' >/dev/null || fail "device login lost after restart"
curl -fsS "${ADM_AUTH[@]}" "$G/v1/admin/mcp-servers" | jq -e '.servers | length == 1 and .[0].name == "ci-mcp" and .[0].headers.Authorization == "[REDACTED]"' >/dev/null || fail "runtime MCP server lost or unmasked after restart"
curl -fsS -X DELETE "${ADM_AUTH[@]}" "$G/v1/admin/mcp-servers/ci-mcp" | jq -e '.deleted == true' >/dev/null || fail "failed to delete runtime MCP server"
ok "restart & admin MCP: logins + runtime MCP survive restart, empty by default, app token 403, secrets masked"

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

# File writes on Linux (agy asks before every write here): inside out/ allowed and returned as an
# artifact; a write into another account's HOME is denied and nothing is written. Since aa16e9c,
# the gateway sends one follow-up so agy can still answer in text; if agy stays silent after that
# too (STUBBORN), the turn ends with tool_denied.
sse_text() { sed -n 's/^data: //p' | jq -r 'select(.type == "text.delta") | .data.text' | tr -d '\n'; }
turns_at_least() { # <sid> <n> [auth_header...]
  local sid="$1" n="$2"
  shift 2
  local hdrs=("$@")
  [ "${#hdrs[@]}" -gt 0 ] || hdrs=("${AUTH[@]}")
  for _ in $(seq 1 75); do
    v=$(curl -fsS "${hdrs[@]}" "$G/v1/sessions/$sid")
    echo "$v" | jq -e --argjson n "$n" '.turns >= $n and .state == "idle"' >/dev/null && return 0
    sleep 0.2
  done
  return 1
}
sid=$(curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"text":"WRITE out/total.txt","account":"dev"}' $G/v1/sessions | jq -r .id)
turns_at_least "$sid" 1 || fail "write turn did not finish"
curl -fsS "${AUTH[@]}" "$G/v1/sessions/$sid" | jq -e '[.artifacts[].name] | index("total.txt") != null' >/dev/null || fail "write into out/ was not allowed: $(curl -fsS "${AUTH[@]}" "$G/v1/sessions/$sid")"

curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"text":"WRITE /data/accounts/stub/stolen.txt"}' "$G/v1/sessions/$sid/messages" >/dev/null
turns_at_least "$sid" 2 || fail "denied write turn did not finish"
docker exec gw-stub test ! -e /data/accounts/stub/stolen.txt || fail "write outside the run folder went through"
evs=$(curl -sN --max-time 2 "${AUTH[@]}" "$G/v1/sessions/$sid/events?after=0" || true)
echo "$evs" | grep -q '"decision":"allowed"' || fail "no allowed permission event"
echo "$evs" | grep -q '"decision":"denied"' || fail "no denied permission event after the outside write: $evs"
echo "$evs" | grep -q '"reason":"a path is outside the run folder"' || fail "missing outside-folder denial reason: $evs"
echo "$evs" | grep -q '"status":"failed"' || fail "denied tool did not fail: $evs"
echo "$evs" | sse_text | grep -q 'Hello world' || fail "missing follow-up answer after denied write: $evs"

curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"text":"STUBBORN WRITE /data/accounts/stub/stolen2.txt"}' "$G/v1/sessions/$sid/messages" >/dev/null
turns_at_least "$sid" 3 || fail "stubborn denied write turn did not finish"
docker exec gw-stub test ! -e /data/accounts/stub/stolen2.txt || fail "stubborn write outside the run folder went through"
evs=$(curl -sN --max-time 2 "${AUTH[@]}" "$G/v1/sessions/$sid/events?after=0" || true)
echo "$evs" | grep -q '"code":"tool_denied"' || fail "no tool_denied error after stubborn denied write: $evs"

# Unnamed token keeps capabilities OFF by default (delete/exec/fetch denied).
curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"text":"DELETE out/total.txt"}' "$G/v1/sessions/$sid/messages" >/dev/null
turns_at_least "$sid" 4 || fail "disabled delete turn did not finish"
evs4=$(curl -sN --max-time 2 "${AUTH[@]}" "$G/v1/sessions/$sid/events?after=0" || true)
echo "$evs4" | grep -q '"kind":"delete","decision":"denied"' || fail "unnamed token delete was not denied: $evs4"
echo "$evs4" | sse_text | grep -q 'delete outcome: deny' || fail "unnamed token allowed delete unexpectedly: $evs4"

curl -fsS -X DELETE "${AUTH[@]}" "$G/v1/sessions/$sid" >/dev/null
ok "writes: out/ allowed (artifact), outside writes denied (follow-up + stubborn tool_denied, nothing written), capabilities OFF for plain token"

# zemetiash token: capabilities ON by default, still strictly confined and SSRF-protected.
zsid=$(curl -fsS "${ZAUTH[@]}" "${JSON[@]}" -d '{"text":"DELETE out/del.txt","account":"dev"}' $G/v1/sessions | jq -r .id)
turns_at_least "$zsid" 1 "${ZAUTH[@]}" || fail "zemetiash delete turn did not finish"
curl -fsS "${ZAUTH[@]}" "${JSON[@]}" -d '{"text":"EXEC ls out"}' "$G/v1/sessions/$zsid/messages" >/dev/null
turns_at_least "$zsid" 2 "${ZAUTH[@]}" || fail "zemetiash exec turn did not finish"
curl -fsS "${ZAUTH[@]}" "${JSON[@]}" -d '{"text":"EXEC rm ../escape.txt"}' "$G/v1/sessions/$zsid/messages" >/dev/null
turns_at_least "$zsid" 3 "${ZAUTH[@]}" || fail "zemetiash blocked exec turn did not finish"
curl -fsS "${ZAUTH[@]}" "${JSON[@]}" -d '{"text":"FETCH http://127.0.0.1:8080/health"}' "$G/v1/sessions/$zsid/messages" >/dev/null
turns_at_least "$zsid" 4 "${ZAUTH[@]}" || fail "zemetiash SSRF turn did not finish"
zevs=$(curl -sN --max-time 2 "${ZAUTH[@]}" "$G/v1/sessions/$zsid/events?after=0" || true)
ztxt=$(echo "$zevs" | sse_text)
echo "$ztxt" | grep -q 'delete outcome: allow' || fail "zemetiash delete in out/ not allowed: $zevs"
echo "$ztxt" | grep -q 'exec outcome: allow' || fail "zemetiash ls out not allowed: $zevs"
echo "$ztxt" | grep -q 'exec outcome: deny' || fail "zemetiash outside rm was not denied: $zevs"
echo "$ztxt" | grep -q 'fetch outcome: deny' || fail "zemetiash internal fetch was not denied: $zevs"
curl -fsS -X DELETE "${ZAUTH[@]}" "$G/v1/sessions/$zsid" >/dev/null
ok "zemetiash capabilities: in-workspace delete/ls allowed, outside rm and internal SSRF fetch denied"
# File store: the closed session's files stay on the agy-files volume, with the library link.
fapp=$(curl -fsS "${AUTH[@]}" "$G/v1/files" | jq -r .app)
docker exec gw-stub test -f "/data/files/$fapp/sessions/$sid/out/total.txt" || fail "session files not kept in the file store after close"
docker exec gw-stub test -L "/data/files/$fapp/sessions/$sid/library" || fail "no library link in the run folder"
curl -fsS "${AUTH[@]}" "$G/v1/files?path=sessions/$sid/out" | jq -e '[.entries[].name] | index("total.txt") != null' >/dev/null || fail "file store listing"
ok "file store: /data/files/$fapp/sessions/<id>/out kept after close, library link, listing"

# "Verification Required": agy answers only that header and logs Google's error (with the link)
# to its own log under the account HOME. The turn must fail, the account must be marked with the
# link, and work pinned to it must be refused with the link.
sid=$(curl -fsS "${AUTH[@]}" "${JSON[@]}" -d '{"text":"VERIFY","account":"stub"}' $G/v1/sessions | jq -r .id)
vurl='https://accounts.google.com/v3/signin/continue?plt=FAKE123&flowName=VerifyAccount'
marked=""
for _ in $(seq 1 50); do
  marked=$(curl -fsS "${AUTH[@]}" "$G/v1/accounts" | jq -c '.accounts[] | select(.id == "stub")')
  echo "$marked" | jq -e '.verificationRequired == true' >/dev/null && break
  sleep 0.2
done
echo "$marked" | jq -e --arg u "$vurl" '.verificationRequired == true and .verification.url == $u' >/dev/null || fail "account not marked with the link: $marked"
code=$(curl -sS -o /tmp/v409.json -w '%{http_code}' "${AUTH[@]}" "${JSON[@]}" -d '{"prompt":"hi","account":"stub","mode":"sync"}' $G/v1/tasks)
[ "$code" = 409 ] && jq -e --arg u "$vurl" '.error == "account_verification_required" and .verificationUrl == $u' /tmp/v409.json >/dev/null || fail "pinned task not refused with the link: $code $(cat /tmp/v409.json)"
curl -fsS -X DELETE "${AUTH[@]}" "$G/v1/sessions/$sid" >/dev/null
ok "Verification Required: turn failed, account marked with Google's link, pinned task 409 with the link"
docker stop -t 20 gw-stub >/dev/null
logs=$(docker logs gw-stub 2>&1)
echo "$logs" | grep -q '"msg":"shutting down"' || { echo "$logs" | tail -20; fail "gateway did not shut down cleanly"; }
ok "SIGTERM: clean shutdown"
echo "all container checks passed"
