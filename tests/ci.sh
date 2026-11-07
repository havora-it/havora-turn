#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-jinja2 python3-jsonschema \
	python3-yaml debhelper devscripts lintian fakeroot systemd nftables iproute2 openssl >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
# havora.safefs aus havora-core (>= 0.79.0) für die Tests: Klon von
# freehold-core (HAVORA_CORE_SRC; der Workflow klont main, lokal
# tests/run-in-container.sh mit HAVORA_CORE_SRC)
PYTHONPATH="${HAVORA_CORE_SRC:?HAVORA_CORE_SRC fehlt: Klon von freehold-core (havora.safefs)}" \
	python3 -m pytest -q -p no:cacheprovider tests
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-turn_*.deb
# Platzhalter für havora-core, havora-host, havora-proxy (eigene Repos) und
# podman (der Installationstest startet keinen Container). Version ist die
# Mindestversion aus debian/control
for p in havora-core havora-host havora-proxy podman; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.0.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-host.deb /tmp/havora-proxy.deb /tmp/podman.deb >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-turn_*.deb >/dev/null
for f in module.yaml schema.json quadlet/havora-turn-coturn.container templates/coturn.json.j2 \
	templates/certsync.conf.j2 templates/status.env.j2 templates/proxy-layer4.caddy.j2 templates/turn.nft.j2; do
	test -f "/usr/share/havora/modules/turn/$f"
done
test -x /usr/share/havora/modules/turn/bin/status
test -x /usr/share/havora/modules/turn/bin/coturn-config
for u in havora-turn-certsync.service havora-turn-certsync.timer havora-turn-certsync-refresh.service; do
	test -f "/usr/lib/systemd/system/$u"
done
systemd-analyze verify /usr/lib/systemd/system/havora-turn-certsync.service \
	/usr/lib/systemd/system/havora-turn-certsync.timer /usr/lib/systemd/system/havora-turn-certsync-refresh.service
# Units aktiviert havora apply, nicht das Paket
test ! -e /etc/systemd/system/timers.target.wants/havora-turn-certsync.timer
test -x /usr/sbin/havora-turn
test -f /usr/share/man/man8/havora-turn.8.gz
# havora.safefs aus dem Klon von freehold-core (havora-core ist hier ein Platzhalter)
HAVORA_CORE_LIB="$HAVORA_CORE_SRC" havora-turn 2>&1 | grep -q certsync
echo "Installationstest OK"
