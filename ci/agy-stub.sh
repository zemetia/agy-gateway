#!/bin/sh
# Stand-in for agy inside the CI container (no Google account there). Used to prove the sign-in /
# import flow and that the gateway cleans up whole process trees on Linux.
#   --version            answers like agy
#   models               signed in exactly when agy's file-storage credential exists in $HOME
#                        (and is not marked REVOKED), as agy 1.5.20 behaves
#   acp --login          the sign-in fake used by the unit tests (test/fake-agy-login.mjs)
#   acp                  the ACP fake used by the unit tests (test/fake-acp.mjs)
#   anything else        print mode (`agy -p ...`): start one child in our process group and one in
#                        a new session (setsid, outside the group), then wait for a long time
# The gateway runs `agy acp --login` with PATH = agy's own directory (so no browser opens);
# the real agy is one static binary, this shell stub needs the usual tools.
PATH=/usr/local/bin:/usr/bin:/bin
export PATH
cred="$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
case "${1:-}" in
  --version) echo "agy-stub 0.0.0"; exit 0 ;;
  models)
    if [ -s "$cred" ] && ! grep -q REVOKED "$cred"; then printf 'stub-model\tStub Model\n'; exit 0; fi
    echo "Error: Please sign in to view available models." >&2
    exit 1 ;;
  acp)
    if [ "${2:-}" = "--login" ]; then exec node /stub/fake-agy-login.mjs; fi
    exec node /stub/fake-acp.mjs "$@" ;;
esac
sleep 611 &
setsid sleep 622 &
exec sleep 633
