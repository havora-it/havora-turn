#!/bin/sh
# Prüfungen nach der Installation, die das Testkit nicht allgemein kennt
# (testkit/module-ci.sh aus havora-core-testkit ruft das Skript als root)
set -eu
test -x /usr/sbin/havora-turn
test -x /usr/share/havora/modules/turn/bin/busy-allocations
test -f /usr/share/man/man8/havora-turn.8.gz
# havora.safefs aus dem Klon von freehold-core (havora-core ist ein Platzhalter)
havora-turn 2>&1 | grep -q certsync
echo "havora-turn: Zusatzprüfung OK"
