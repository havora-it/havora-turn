# havora-turn

TURN-Server von Havora Workspace, Basismodul `turn` für `havora` (Grundausstattung zusammen mit dem Chat, Entscheidung Thorsten 2026-10-31). Grundlage ist coturn (BSD-3-Clause), unverändert aus `freehold-images` (`havora-turn/coturn`, Spiegel des Upstream-Images `coturn/coturn:<version>-trixie`). Nutzer: Anrufe im Chat (Synapse für Anrufe zwischen zwei Personen, Element Call über LiveKit, havora-chat ≥ 0.3.0), später Jitsi (havora-meet).

## Aufbau

- coturn läuft rootless beim Dienstnutzer `hv-turn` als **Edge-Dienst** (`Network=host`, CLAUDE.md): Die Kette `input` der Host-Firewall gilt, coturn sieht die echten Adressen der Clients.
- Ports: **UDP und TCP 3478**, **TLS 5349**, Relay-Bereich **UDP 20000–21999** (`turn.relay_ports`; außerhalb von LiveKit 7881/7882 und JVB 10000, unterhalb der Ports für ausgehende Verbindungen des Kernels).
- **Erreichbarkeit (ADR 0042, ab 0.2.0, havora-core ≥ 0.120.0, havora-proxy ≥ 0.24.0):** Dienst `turn.turn` der Klasse **folgt** (`module.yaml: exposure`). Öffentlich genau dann, wenn ein öffentlicher Dienst TURN braucht (`needs: [turn.turn]`: `meet.web`, `chat.clients`); sonst nur intern (WireGuard, LAN). Die Ports trägt havora-core aus `exposure` in `30-exposure.nft` ein (`public_*` bzw. `internal_*`); `50-turn.nft` behält nur die Relay-Sperre. Intern meldet havora-turn die Durchreichung auf 443 (SNI) nicht an, und „TURN“ in `havora status` prüft 443 nicht und sagt „nur intern“.
- **TLS über 443:** havora-proxy (≥ 0.6.0, Image mit caddy-l4) schaut vor TLS in den ClientHello und reicht Verbindungen mit SNI `turn.<domain>` roh an `127.0.0.1:5349` durch (`/etc/havora/proxy.d/layer4/turn.caddy`); alles andere bleibt beim HTTP-Server. coturn beendet TLS selbst. Abschaltbar mit `turn.tls_443: false`.
- **Zugangsdaten nur zeitlich begrenzt** (`use-auth-secret`, RFC 8489 „TURN REST API“): Benutzername `<Ablauf als Unix-Zeit>:<Name>`, Passwort Base64(HMAC-SHA1(Secret, Benutzername)). Das Secret `turn_secret` erzeugt havora-core; Synapse (`turn_shared_secret`) und LiveKit (`rtc.turn_servers[].secret`) leiten damit Zugänge ab. Laufzeit `turn.credential_lifetime` (Standard `24h`). Feste Konten gibt es nicht.
- **Zertifikat:** Wildcard `*.<domain>` von havora-proxy. `havora-turn certsync` (root, beim Start und alle 15 Minuten) kopiert das neueste nach `/srv/hv/turn/tls/` (Schlüssel 0600 `hv-turn`) und lässt coturn es neu laden (`SIGUSR2`, ohne Unterbrechung). Startet coturn gerade (`activating` bis zum ersten Healthcheck), wartet certsync bis zu 330 s darauf, sonst ginge das Neuladen verloren. Fehlt es noch, legt es ein selbst signiertes an (`havora status`: WARN); beim ersten Zertifikat startet coturn neu, da es vorher ohne TLS lief.
- **Relay-Adressen:** `bin/coturn-config` baut beim Start des Containers `turnserver.conf` aus `coturn.json` (havora apply). Relay-Adressen sind die Quelladressen der Standardrouten (IPv4, IPv6). Ohne diese Festlegung nähme coturn die Adresse, auf der der Client ankam – über havora-proxy wäre das 127.0.0.1. Hinter NAT (Selfhosting): `server.ipv4` auf die öffentliche Adresse setzen, dann `external-ip=<öffentlich>/<privat>`; am Router UDP/TCP 3478, TCP 5349 und den Relay-Bereich weiterleiten.

| Was | Wo |
|---|---|
| Home von `hv-turn`: Einstellungen, Zertifikat, Podman-Speicher | `<pool>/hv/turn` → `/srv/hv/turn` |
| Einstellungen mit Secret (0600 `hv-turn`) | `/srv/hv/turn/coturn.json` |
| Erzeugt beim Start (0600 `hv-turn`) | `/srv/hv/turn/etc/turnserver.conf` |
| Zertifikat (Kopie) | `/srv/hv/turn/tls/{fullchain,privkey}.pem`, `/etc/havora/turn-certsync.conf` |
| SNI-Durchreichung auf 443 | `/etc/havora/proxy.d/layer4/turn.caddy` |
| Firewall | `/etc/havora/firewall.d/50-turn.nft` |
| Quadlet | `/etc/containers/systemd/users/<UID>/havora-turn-coturn.container` |
| Units (root) | `havora-turn-certsync.service`, `.timer`, `havora-turn-certsync-refresh.service` |

## Sicherheit

- **Keine Weiterleitung in interne Netze** (`denied-peer-ip`; coturn kennt nur Bereiche, `coturn-config` rechnet CIDR um und fasst zusammen; kein Bereich beginnt mit `0.0.0.0` bzw. `::`, weil coturn 4.18 das als offenen Anfang liest und der Bereich dann für alle IPv4-Adressen gälte): IPv4 `0/8`, `10/8`, `100.64/10` (CGNAT), `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.168/16`, `198.18/15`, `224/4` (Multicast), `240/4`; IPv6 `::1`, `::ffff:0:0/96` (IPv4-mapped), `64:ff9b::/96` und `64:ff9b:1::/48` (NAT64), `100::/64`, `2001::/32` (Teredo), `2002::/16` (6to4), `fc00::/7`, `fe80::/10`, `ff00::/8`; dazu das WireGuard-Netz, `access.internal_networks`, die Adresse der internen Dienste (AD) und `turn.denied_networks`.
- **Relay zu Adressen des Servers selbst** (über `lo`): nftables lässt aus dem Relay-Bereich nur Ziele auf öffentlichen UDP-Ports durch (z. B. LiveKit 7882 für Element Call über TURN). Sonst erreichte ein TURN-Nutzer UDP-Dienste, die die Firewall von außen sperrt (NTP, Kerberos, CLDAP …).
- `no-tcp-relay` (WebRTC braucht nur UDP-Relays), `no-multicast-peers`, Quoten `user-quota` (12 je Zugang), `total-quota` (300), `max-bps` (10 Mbit/s je Relay-Adresse), `stale-nonce=600`.
- coturn 4.18 hat TLS 1.0/1.1, die Telnet-CLI und DTLS ohne ausdrückliche Option aus; `no-tlsv1`, `no-tlsv1_1` und `no-cli` gibt es dort nicht mehr (`no-cli` meldet „deprecated“). Geprüft im E2E: TLS 1.1 abgewiesen, 5766 zu.
- Container read-only, `NoNewPrivileges`, alle Capabilities weg bis auf `NET_BIND_SERVICE`: `turnserver` trägt im Upstream-Image die Datei-Capability `cap_net_bind_service+ep`; fehlt sie in der Begrenzungsmenge, verweigert der Kernel den Start (EPERM). Rootless wirkt sie nur im Namensraum des Nutzers, Ports < 1024 des Hosts bleiben zu.

## CrowdSec

Logs gehen per `LogDriver=journald` ins Journal (`SYSLOG_IDENTIFIER=coturn`). Im Hub gibt es **keinen Parser und kein Szenario für coturn** (Stand 2026-10-31, gesucht nach turn, stun, coturn). Eine eigene Erkennung lohnt mit coturn 4.18 noch nicht: Fehlgeschlagene Anmeldungen („credentials of user <…> are wrong“, „have expired“) und abgewiesene Ziele („A peer IP … denied“) stehen ohne Adresse des Clients im Log, nur mit Sitzungsnummer (die Adresse steht erst bei `verbose` in anderen Zeilen). Raten lässt sich das Secret nicht (HMAC-SHA1 mit 256 Bit). Der nftables-Bouncer schützt die Ports wie alle anderen. Offen: Upstream-Änderung (Adresse in den Fehlerzeilen) oder ein Parser über die Sitzungsnummer.

## Status

`havora status` (bzw. Checkmk):
- **TURN:** STUN-Bindungsanfrage über UDP 3478, TCP 3478, TLS 5349 und TLS über 443 (SNI `turn.<domain>`), Zertifikat geprüft wie von einem Client (System-CAs, Name). CRIT, wenn ein Weg nicht antwortet; WARN, wenn das Zertifikat nicht vertrauenswürdig ist.
- **TURN-Zertifikat:** Laufzeit der Kopie; WARN unter 14 Tagen bzw. solange selbst signiert, CRIT unter 5 Tagen.

## Antwortdatei

```yaml
turn:
  credential_lifetime: 24h      # 12h, 1d …; LiveKit begrenzt selbst auf 24h
  relay_ports: {min: 20000, max: 21999}
  user_quota: 12
  total_quota: 300
  max_bps: 1250000              # Byte/s je Relay-Adresse, 0 = unbegrenzt
  tls_443: true
  denied_networks: []           # zusätzlich gesperrt (CIDR)
```

## Tests

- **Forgejo-CI** über `module-test` aus freehold-ci mit dem Testkit aus havora-core (ADR 0046; lokal auf pvebuild `sh ../freehold-core/testkit/run-in-container.sh .`): Lint, pytest mit dem echten Renderer (Vertrag, Schema, Templates, `coturn-config` mit Bereichen, NAT und TLS, Firewall-Snippet gegen eine nachgebaute Tabelle, Quadlet-Regeln, certsync, Status gegen einen STUN-Testserver), Paketbau, lintian, Installationstest (allgemein aus dem Testkit, dazu `tests/install-check.sh`).
- **E2E** (`tests/vm/run-e2e.sh`, Eingabe aus `tests/vm/eingabe.sh`) auf dem Proxmox der Sandbox: bashclub OS aus der ISO, Minimalausstattung plus havora-db, havora-chat und havora-turn. Siehe dort und unten.

## Offen

- CrowdSec-Erkennung (siehe oben).
- Echte Anrufe über TURN (Element Call bzw. Element X hinter einer Firewall, die nur 443 erlaubt) sind nicht automatisiert geprüft; das E2E prüft Zuteilung, Weiterleitung und Sperren mit einem eigenen TURN-Client.
- Bei TLS über 443 sieht coturn als Absender 127.0.0.1 (Quoten und Logs). coturn kennt PROXY-Protokoll nur auf einem eigenen TCP-Port ohne TLS (`tcp-proxy-port`); Caddy müsste dafür TLS selbst beenden. Bewusst nicht so gebaut (Entscheidung: rohe Durchreichung).
- Jitsi (havora-meet) nutzt dieselben Zugangsdaten, sobald es das Modul gibt.

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).
