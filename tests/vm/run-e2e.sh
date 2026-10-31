#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086,SC1111
# E2E havora-turn auf dem Proxmox der Sandbox (als root dort): frische VM
# mit bashclub OS aus der ISO (16 GB RAM), Minimalausstattung (core, host,
# firewall, crowdsec, identity, proxy, antivirus) plus havora-db,
# havora-chat und havora-turn aus <eingabe>, havora apply, Container
# healthy. Dann TURN mit zeitlich begrenzten Zugangsdaten über UDP 3478,
# TCP 3478, TLS 5349 und TLS über 443 (SNI turn.<domain>, caddy-l4 in
# havora-proxy), Weiterleitung zu einem Peer und zurück, abgelaufene bzw.
# falsche Zugänge abgewiesen, keine Weiterleitung in private Netze bzw. auf
# 127.0.0.1, Zugang von Synapse (/voip/turnServer), LiveKit mit coturn,
# alle HTTPS-Seiten weiter da, nmap von außen, Neustart mit Tang. Danach VM
# löschen (--keep: behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: aus tests/vm/eingabe.sh
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
# IMAGES=override: havora-proxy/caddy und havora-turn/coturn aus
#   registry.havora-it.de/turn-e2e/… (vor der Veröffentlichung durch
#   freehold-images, tests/vm/images.sh)
# SKIP_SETUP=1: VM aus einem früheren Lauf (--keep) weiterverwenden, nur
#   die Pakete aus <eingabe> neu installieren (Fehlersuche)
set -u
input=$(cd "$1" && pwd)
keep=${2:-}
vmid=${VMID:-9292}
ip=${IP:-10.91.0.192}
mac=${MAC:-52:54:00:91:01:92}
infra=10.91.0.20
domain=e2e.example.org
failed=0
out=/tmp/e2e-turn-$vmid
: >"$out-messung.txt"
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
sut() { timeout 900 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -15
		failed=$((failed + 1))
	fi
	grep '^MESSUNG ' "$out-check.txt" | sed 's/^MESSUNG //' >>"$out-messung.txt"
}
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
pc() { sut "E2E_DOMAIN=$domain bash /root/e2e/checks.sh $*"; }
# TURN-Client aus dem Namespace extern (öffentliche Quelle 192.0.2.7) bzw. vom Server selbst
ext() { sut "ip netns exec extern env TURN_ADDR=192.0.2.1 E2E_DOMAIN=$domain python3 /root/e2e/turn-e2e.py $*"; }
loc() { sut "TURN_ADDR=127.0.0.1 E2E_DOMAIN=$domain python3 /root/e2e/turn-e2e.py $*"; }
healthy() {
	sut "havora status --json" | python3 -c '
import json, sys
for c in json.load(sys.stdin)["containers"]:
    if c["service"] == sys.argv[1] and not c["oneshot"]:
        print(c["component"], c["active_state"], c["health"], c["image"])' "$1" >"$out-containers.txt" || return 1
	cat "$out-containers.txt"
	for c in $2; do
		grep -q "^$c active healthy registry.havora-it.de/havora-$1/" "$out-containers.txt" || return 1
	done
	[ "$(wc -l <"$out-containers.txt")" -eq "$(echo $2 | wc -w)" ]
}
# Ausdruck des Wiederherstellungsschlüssels (havora-core >= 0.12.0) macht
# der Test nicht: Diese WARN zählt hier nicht
recovery='"Havora Wiederherstellung"'
status_green() {
	for _ in $(seq 18); do
		ssh $ssh_opts root@$ip "! /usr/lib/check_mk_agent/local/havora | grep -E '^[123] ' | grep -v '$recovery'" && return 0
		sleep 10
	done
	ssh $ssh_opts root@$ip /usr/lib/check_mk_agent/local/havora | grep -E '^[123] '
	return 1
}
memory() {
	sut "echo MESSUNG Speicher coturn $1: \$((\$(systemctl --user -M hv-turn@ show -P MemoryCurrent havora-turn-coturn.service 2>/dev/null || echo 0) / 1048576)) MiB
		echo MESSUNG Speicher Caddy $1: \$((\$(systemctl --user -M hv-proxy@ show -P MemoryCurrent havora-proxy-caddy.service 2>/dev/null || echo 0) / 1048576)) MiB
		echo MESSUNG Speicher $1 gesamt: \$(LC_ALL=C free -m | awk '/^Mem:/ {print \$3 \" MiB belegt, \" \$7 \" MiB verfügbar von \" \$2}')"
}
# Alle HTTPS-Adressen von außen (Caddy mit caddy-l4 vor TLS)
https_pages() {
	sut "set -e
		c() { ip netns exec extern curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert /root/e2e-acme-root.pem --resolve \$1.$domain:443:192.0.2.1 https://\$1.$domain\$2; }
		a() { ip netns exec extern curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert /root/e2e-acme-root.pem --resolve $domain:443:192.0.2.1 https://$domain\$1; }
		for x in 'matrix /_matrix/client/versions 200' 'chat / 200' 'account /.well-known/openid-configuration 200' 'call /livekit/jwt/healthz 200' 'sso / 200' 'admin / 403' 'gibtsnicht / 404'; do
			set -- \$x
			got=\$(c \$1 \$2)
			echo \"OK https://\$1.$domain\$2: \$got\"
			[ \"\$got\" = \$3 ]
		done
		got=\$(a /.well-known/matrix/client); echo \"OK https://$domain/.well-known/matrix/client: \$got\"; [ \"\$got\" = 200 ]
		# turn.<domain> spricht kein HTTP: die Verbindung geht an coturn
		! ip netns exec extern curl -s -o /dev/null --max-time 5 --cacert /root/e2e-acme-root.pem --resolve turn.$domain:443:192.0.2.1 https://turn.$domain/
		echo 'OK https://turn.$domain/ kein HTTP (an coturn durchgereicht)'"
}
nmap_extern() {
	sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y nmap >/dev/null
		ip netns exec extern nmap -n -Pn -sS -p- --min-rate 5000 -oG - -S 192.0.2.7 192.0.2.1 >/tmp/nmap4.txt 2>&1
		ip netns exec extern nmap -n -Pn -6 -sS -p- --min-rate 5000 -oG - 2001:db8:e2e::1 >/tmp/nmap6.txt 2>&1
		ip netns exec extern nmap -n -Pn -sU -p 3478,5349,5766,7882,20000,21999,22000,123,88,389 -oG - 192.0.2.1 >/tmp/nmapu.txt 2>&1
		rc=0
		for f in 4 6; do
			open=\$(grep -o '[0-9]*/open/tcp' /tmp/nmap\$f.txt | cut -d/ -f1 | sort -n | xargs)
			echo \"MESSUNG nmap IPv\$f TCP offen: \$open\"
			[ \"\$open\" = '80 443 3478 5349 7881' ] || rc=1
		done
		udp=\$(grep -o '[0-9]*/[a-z|]*/udp' /tmp/nmapu.txt | xargs)
		echo \"MESSUNG nmap IPv4 UDP (Auswahl): \$udp\"
		# 3478 (STUN antwortet) und 7882 offen; Relay-Ports ohne Allocation
		# antworten nicht (open|filtered bzw. closed), alles andere gefiltert
		echo \"\$udp\" | grep -q '3478/open/' || rc=1
		echo \"\$udp\" | grep -q '7882/open' || rc=1
		# gesperrt: keine Antwort (open|filtered), keine Ablehnung
		for p in 22000 123 88 389 5766 5349; do echo \"\$udp\" | grep -q \"\$p/open|filtered/\" || rc=1; done
		exit \$rc"
}

if [ "${SKIP_SETUP:-}" = 1 ]; then
	echo "== VM $vmid ($ip) aus einem früheren Lauf"
	scp $ssh_opts -q -r "$input"/* "root@$ip:/root/e2e/"
	check "Pakete installieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y --reinstall /root/e2e/*.deb"
else
	echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
	PORT=${PORT:-8192} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
	# Referenz-Hardware: 16 GB RAM (bashclub-os-sut.sh legt 6 GB an)
	qm stop "$vmid" >/dev/null 2>&1
	qm set "$vmid" --memory 16384 --cores 4 >/dev/null
	qm start "$vmid"
	wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }

	thp=$(infra "sudo tang-show-keys" | head -1)
	disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
	sut "mkdir -p /root/e2e"
	scp $ssh_opts -q -r "$input"/* "root@$ip:/root/e2e/"
	sut "cp /root/e2e/crowdsec-apt-source.sh /root/e2e/havora-thirdparty.asc /root/e2e/identity-e2e.py /root/e2e/smtp-sink.py /root/"
	sut "cat /root/e2e/staende.txt" | sed 's/^/       Stand: /'
	check "Installer-Ersatz (rpool/hv, Tang, Test-Registry)" sut "sh /root/e2e/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
	check "Testnetz: Pebble, Knot, Namespace extern" pc testnetz
	sut "systemctl stop e2e-backend.service"
	sut "printf 'smtp_password: e2e-platzhalter-smtp\n' >>/root/secrets.yaml && sed 's/__TANG_THP__/$thp/' /root/e2e/havora.yaml >/root/havora.yaml"
	check "Antwortdatei mit Wurzel der ACME-CA" pc antwortdatei
	check "Pakete installieren" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/e2e/*.deb"
	check "Images (${IMAGES:-freehold-images})" sut "sh /root/e2e/images.sh ${IMAGES:-}"
fi
[ "$failed" -eq 0 ] || { echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"; exit 1; }

echo "== Einrichtung"
check "havora validate (keine WARNUNG zu turn)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^OK' && ! ssh $ssh_opts root@$ip 'havora validate' 2>&1 | grep -Eq 'WARNUNG (turn|chat|proxy)'"
check "havora apply -n: coturn, Firewall, SNI-Durchreichung" sut "havora apply -n >/tmp/plan.txt; grep -q 'havora-turn-coturn.container' /tmp/plan.txt && grep -q '50-turn.nft' /tmp/plan.txt && grep -q 'proxy.d/layer4/turn.caddy' /tmp/plan.txt && grep -q 'turn_secret' /tmp/plan.txt"
sut "cat /tmp/plan.txt" >"$out-plan.txt" 2>&1
check "havora apply" sut "havora apply"
check "Chat-Container nach dem ersten apply aktiv" sut "timeout 600 sh -c 'until systemctl --user -M hv-chat@ is-active -q havora-chat-synapse.service && systemctl --user -M hv-chat@ is-active -q havora-chat-mas.service; do sleep 5; done'"
check "Idempotenz: apply -n leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
check "coturn healthy" healthy turn coturn
check "Caddy mit caddy-l4 (Listener-Wrapper layer4)" sut "systemd-run --quiet --machine=hv-proxy@ --user --pipe --wait podman exec havora-proxy-caddy caddy list-modules | grep -qx caddy.listeners.layer4"
check "Caddy healthy" healthy proxy caddy
check "Synapse, MAS, Element Web, LiveKit, lk-jwt healthy" healthy chat "synapse mas element-web livekit lk-jwt"
check "Zertifikat *.$domain von der ACME-CA" pc zertifikat
# Nur Test: Wurzel der Test-CA in den Zertifikatsspeicher des Hosts (wie
# eine eigene CA beim Selfhosting), für havora status (TLS-Prüfung)
check "Wurzel der Test-CA im Host" sut "cp /root/e2e-acme-root.pem /usr/local/share/ca-certificates/e2e-acme.crt && update-ca-certificates >/dev/null"
check "certsync: Wildcard für coturn (kein Platzhalter), coturn lädt neu" sut "systemctl start havora-turn-certsync-refresh.service && test ! -e /srv/hv/turn/tls/placeholder && openssl x509 -noout -ext subjectAltName -in /srv/hv/turn/tls/fullchain.pem | grep -q 'DNS:\*.$domain' && test \"\$(stat -c '%a %U' /srv/hv/turn/tls/privkey.pem)\" = '600 hv-turn'"
check "turnserver.conf: Relay-Adresse, Secret, Sperren, TLS" sut "f=/srv/hv/turn/etc/turnserver.conf; test \"\$(stat -c '%a %U' \$f)\" = '600 hv-turn' && grep -qx 'relay-ip=$ip' \$f && grep -qx use-auth-secret \$f && grep -qx 'cert=/etc/coturn/tls/fullchain.pem' \$f && grep -qx 'denied-peer-ip=10.0.0.0-10.255.255.255' \$f && grep -qx no-tcp-relay \$f && echo MESSUNG \$(grep -c denied-peer-ip \$f) gesperrte Bereiche"
check "Ports: 3478 UDP/TCP, 5349 TCP, keine CLI (5766); Firewall-Snippet" sut "ss -Hlun | grep -q ':3478 ' && ss -Hltn | grep -q ':3478 ' && ss -Hltn | grep -q ':5349 ' && ! ss -Hltn | grep -q ':5766 ' && nft list set inet host public_udp | grep -q '20000-21999' && nft list chain inet host output | grep -q 'udp sport 20000-21999 udp dport != @public_udp drop'"
check "Container: read-only, nur NET_BIND_SERVICE, Speichergrenze" sut "runuser -u hv-turn -- env XDG_RUNTIME_DIR=/run/user/\$(id -u hv-turn) podman inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.EffectiveCaps}}' havora-turn-coturn | tee /dev/stderr | grep -qx 'true \\[CAP_NET_BIND_SERVICE\\]' && test \$(systemctl --user -M hv-turn@ show -P MemoryMax havora-turn-coturn.service) = 268435456"
# Der erste Abgleich des Chats mit dem AD läuft oft, bevor MAS bereit ist
# (havora-chat: nur WARN, nächster Lauf in 15 min): jetzt nachholen
sut "havora-chat sync >/dev/null 2>&1"
check "Status ohne WARN/CRIT (TURN, TURN-Zertifikat)" status_green
sut "havora status" >"$out-status.txt" 2>&1
sed 's/^/       /' "$out-status.txt" | grep -i -E 'turn|anruf|proxy'
check "Speicher nach dem Start" memory "nach Start"

echo "== TURN von außen (192.0.2.7)"
for way in udp tcp tls5349 tls443; do
	check "Allocate über $way, Weiterleitung zum Peer 192.0.2.8 und zurück" ext allocate $way --peer 192.0.2.8
done
check "Abgelaufener Zugang abgewiesen (UDP, TLS 443)" sh -c "ssh $ssh_opts root@$ip 'cd /; ip netns exec extern env TURN_ADDR=192.0.2.1 python3 /root/e2e/turn-e2e.py expired udp && ip netns exec extern env TURN_ADDR=192.0.2.1 python3 /root/e2e/turn-e2e.py expired tls443'"
check "Falsches Secret abgewiesen (TCP)" ext wrong tcp
check "Keine Weiterleitung in private Netze, Loopback, Link-Local, CGNAT, Multicast" ext denied udp 127.0.0.1 $ip 10.91.0.1 10.77.0.1 169.254.1.3 192.168.1.1 172.16.0.1 100.64.0.1 224.0.0.1 0.0.0.1 240.0.0.1
check "Keine Weiterleitung auf 127.0.0.1 auch über TLS 443" ext denied tls443 127.0.0.1 10.91.0.20
check "TLS 1.1 an 5349 abgewiesen, TLS 1.2 angenommen" sut "ip netns exec extern sh -c 'echo | openssl s_client -connect 192.0.2.1:5349 -servername turn.$domain -tls1_1 -cipher DEFAULT@SECLEVEL=0 >/tmp/tls11.txt 2>&1; ! grep -q \"^New, TLS\" /tmp/tls11.txt && echo | openssl s_client -connect 192.0.2.1:5349 -servername turn.$domain -tls1_2 -CAfile /root/e2e-acme-root.pem -verify_return_error 2>/dev/null | grep -q \"Verify return code: 0\"' && echo 'OK TLS 1.1 abgewiesen'"
check "Alle HTTPS-Seiten weiter erreichbar (caddy-l4 vor TLS)" https_pages

echo "== Synapse und LiveKit"
check "Bot-Konto e2e-bot in havora-chat-bots, Token" sut "havora-chat sync >/dev/null 2>&1; samba-tool user add e2e-bot --random-password >/dev/null && samba-tool group addmembers havora-chat-bots e2e-bot >/dev/null && havora-chat bot token e2e-bot --label E2E >/tmp/bot.txt; sed -n 's/^Token: *//p' /tmp/bot.txt >/root/bot-token; chmod 600 /root/bot-token; test -s /root/bot-token"
check "Synapse /voip/turnServer, Zugang gilt über UDP mit Weiterleitung" ext synapse udp /root/bot-token --peer 192.0.2.8
check "Zugang von Synapse gilt über TLS 443" ext synapse tls443 /root/bot-token
check "LiveKit: coturn in rtc.turn_servers (Secret, TTL 24h), eingebautes TURN aus, healthy" sut "python3 -c \"import yaml; c = yaml.safe_load(open('/srv/hv/chat/livekit.yaml')); t = c['rtc']['turn_servers']; s = open('/var/lib/havora/secrets/turn_secret').read().strip(); assert [(x['protocol'], x['port']) for x in t] == [('udp', 3478), ('tcp', 3478), ('tls', 443)], t; assert all(x['secret'] == s and x['ttl'] == 86400 and x['host'] == 'turn.$domain' for x in t); assert c['turn']['enabled'] is False; print('OK LiveKit', len(t), 'TURN-Server')\" && ! journalctl -q --user-unit=havora-chat-livekit.service -M hv-chat@ 2>/dev/null | grep -i 'turn' | grep -iq 'error'"

echo "== Firewall"
check "nmap von außen: TCP nur 80/443/3478/5349/7881, UDP 3478/7882" nmap_extern
check "Keine Sperre für den Test-Client (192.0.2.7)" sut "! cscli decisions list -o raw | grep -q '192.0.2.7'"
check "Speicher nach den Prüfungen" memory "nach Prüfungen"
check "Idempotenz nach den Prüfungen" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
check "Log von coturn im Journal (SYSLOG_IDENTIFIER coturn)" sut "journalctl -q -t coturn --since '-2h' | grep -q 'listener opened\\|Relay ports initialization done\\|credentials of user'"

echo "== Neustart"
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
check "rpool/hv entsperrt (Tang)" sut "timeout 120 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "coturn, Caddy, Synapse und LiveKit nach Neustart aktiv" sut "timeout 600 sh -c 'until systemctl --user -M hv-turn@ is-active -q havora-turn-coturn.service && systemctl --user -M hv-proxy@ is-active -q havora-proxy-caddy.service && systemctl --user -M hv-chat@ is-active -q havora-chat-synapse.service && systemctl --user -M hv-chat@ is-active -q havora-chat-livekit.service; do sleep 5; done'"
check "coturn healthy nach Neustart" healthy turn coturn
check "Status nach Neustart ohne WARN/CRIT" status_green
check "apply -n nach Neustart leer" sut "havora apply -n | grep -qx 'Keine Änderungen.'"
# Namespace extern ist nach dem Neustart weg: vom Server selbst
for way in udp tcp tls5349 tls443; do
	check "Nach Neustart: Allocate über $way (vom Server)" loc allocate $way
done
check "Nach Neustart: abgelaufener Zugang abgewiesen" loc expired tls443
check "Nach Neustart: Synapse /voip/turnServer" sh -c "ssh $ssh_opts root@$ip 'cd /; TURN_ADDR=127.0.0.1 python3 /root/e2e/turn-e2e.py synapse tls443 /root/bot-token'"
check "Speicher nach Neustart" memory "nach Neustart"

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1
	qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Messwerte"
sed 's/^/       /' "$out-messung.txt"
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
