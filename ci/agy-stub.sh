#!/bin/sh
# Stand-in for agy inside the CI container (no Google sign-in there). Used only to prove that the
# gateway cleans up whole process trees on Linux.
#   --version / models   answer like a signed-in agy
#   acp                  the ACP fake used by the unit tests (test/fake-acp.mjs)
#   anything else        print mode (`agy -p ...`): start one child in our process group and one in
#                        a new session (setsid, outside the group), then wait for a long time
case "${1:-}" in
  --version) echo "agy-stub 0.0.0"; exit 0 ;;
  models) printf 'stub-model\tStub Model\n'; exit 0 ;;
  acp) exec node /stub/fake-acp.mjs "$@" ;;
esac
sleep 611 &
setsid sleep 622 &
exec sleep 633
