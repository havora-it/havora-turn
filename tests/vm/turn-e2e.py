#!/usr/bin/python3
"""TURN-Client für das E2E von havora-turn (nur Standardbibliothek).

Spricht TURN (RFC 8656) über UDP, TCP und TLS mit zeitlich begrenzten
Zugangsdaten (Benutzername <Ablauf>:<Name>, Passwort
Base64(HMAC-SHA1(Secret, Benutzername))).

  turn-e2e.py allocate <weg> [--peer IP]
      Zugang aus dem Secret auf dem Server; Allocate, bei --peer
      CreatePermission, Send-Indication an einen eigenen UDP-Empfänger auf
      IP und Antwort zurück (Daten-Indication): Weiterleitung geht.
  turn-e2e.py denied <weg> IP…
      CreatePermission zu jedem IP muss mit 403 scheitern.
  turn-e2e.py expired <weg>     abgelaufener Zugang: 401
  turn-e2e.py wrong <weg>       falsches Secret: 401
  turn-e2e.py synapse <weg> <token-datei> [--peer IP]
      Zugang von Synapse (/voip/turnServer mit dem Token), damit Allocate
      (und Weiterleitung); prüft die URIs und die Laufzeit.

<weg>: udp | tcp | tls5349 | tls443. Ziel TURN_ADDR (Standard 192.0.2.1),
Name TURN_HOST (turn.<E2E_DOMAIN>), CA für TLS E2E_CA (/root/e2e-acme-root.pem).
Ausgabe: Zeilen "OK …" bzw. Fehler mit Exit 1.
"""
import base64
import hashlib
import hmac
import json
import os
import socket
import ssl
import struct
import sys
import time
import urllib.request

DOMAIN = os.environ.get("E2E_DOMAIN", "e2e.example.org")
HOST = os.environ.get("TURN_HOST", f"turn.{DOMAIN}")
ADDR = os.environ.get("TURN_ADDR", "192.0.2.1")
CA = os.environ.get("E2E_CA", "/root/e2e-acme-root.pem")
SECRET_FILE = os.environ.get("TURN_SECRET_FILE", "/var/lib/havora/secrets/turn_secret")
MAGIC = 0x2112A442
PORTS = {"udp": 3478, "tcp": 3478, "tls5349": 5349, "tls443": 443}

ALLOCATE, REFRESH, SEND, DATA, CREATE_PERMISSION = 0x0003, 0x0004, 0x0016, 0x0017, 0x0008
A_USERNAME, A_MI, A_ERROR, A_PEER, A_DATA, A_REALM, A_NONCE, A_RELAYED, A_TRANSPORT, A_MAPPED, A_LIFETIME = (
    0x0006, 0x0008, 0x0009, 0x0012, 0x0013, 0x0014, 0x0015, 0x0016, 0x0019, 0x0020, 0x000D)


class TurnError(Exception):
    def __init__(self, code, reason):
        super().__init__(f"{code} {reason}")
        self.code = code


def attr(kind, value):
    return struct.pack("!HH", kind, len(value)) + value + b"\0" * (-len(value) % 4)


def xor_address(ip, port):
    packed = socket.inet_aton(ip)
    x = bytes(a ^ b for a, b in zip(packed, struct.pack("!I", MAGIC)))
    return struct.pack("!BBH", 0, 1, port ^ (MAGIC >> 16)) + x


def parse_xor_address(value):
    port = struct.unpack("!H", value[2:4])[0] ^ (MAGIC >> 16)
    ip = socket.inet_ntoa(bytes(a ^ b for a, b in zip(value[4:8], struct.pack("!I", MAGIC))))
    return ip, port


def parse(data):
    kind, length, cookie = struct.unpack("!HHI", data[:8])
    if cookie != MAGIC:
        raise ValueError("keine STUN-Nachricht")
    attrs, pos = {}, 20
    while pos < 20 + length:
        a, n = struct.unpack("!HH", data[pos:pos + 4])
        attrs.setdefault(a, data[pos + 4:pos + 4 + n])
        pos += 4 + n + (-n % 4)
    return kind, data[8:20], attrs


class Client:
    def __init__(self, way, username, password):
        self.way, self.username, self.password = way, username, password
        self.realm = self.nonce = None
        port = PORTS[way]
        if way == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.connect((ADDR, port))
        else:
            self.sock = socket.create_connection((ADDR, port), timeout=10)
            if way.startswith("tls"):
                ctx = ssl.create_default_context(cafile=CA)
                # Nur TLS ab 1.2 (der Server lehnt älteres ab, eigene Prüfung)
                self.sock = ctx.wrap_socket(self.sock, server_hostname=HOST)
        self.sock.settimeout(10)
        self.buffer = b""

    def recv_message(self):
        if self.way == "udp":
            return self.sock.recv(4096)
        while True:
            if len(self.buffer) >= 20:
                n = 20 + struct.unpack("!H", self.buffer[2:4])[0]
                if len(self.buffer) >= n:
                    msg, self.buffer = self.buffer[:n], self.buffer[n:]
                    return msg
            chunk = self.sock.recv(4096)
            if not chunk:
                raise OSError("Verbindung geschlossen")
            self.buffer += chunk

    def message(self, kind, attrs, auth=True):
        txid = os.urandom(12)
        body = b"".join(attrs)
        if auth and self.nonce:
            body += attr(A_USERNAME, self.username.encode()) + attr(A_REALM, self.realm) + attr(A_NONCE, self.nonce)
            key = hashlib.md5(self.username.encode() + b":" + self.realm + b":" + self.password.encode()).digest()
            head = struct.pack("!HHI", kind, len(body) + 24, MAGIC) + txid
            mac = hmac.new(key, head + body, hashlib.sha1).digest()
            body += attr(A_MI, mac)
        return struct.pack("!HHI", kind, len(body), MAGIC) + txid + body, txid

    def request(self, kind, attrs):
        for _ in range(3):
            msg, txid = self.message(kind, attrs)
            self.sock.send(msg) if self.way == "udp" else self.sock.sendall(msg)
            while True:
                rkind, rtx, rattrs = parse(self.recv_message())
                if rtx == txid:
                    break
            if rkind & 0x0110 == 0x0100:
                return rattrs
            err = rattrs.get(A_ERROR, b"\0\0\0\0")
            code = (err[2] & 7) * 100 + err[3]
            # 401 ohne Zugang bzw. 438 (veraltete Nonce): mit Realm und Nonce wiederholen
            if code in (401, 438) and A_NONCE in rattrs and (code == 438 or self.nonce is None):
                self.realm, self.nonce = rattrs[A_REALM], rattrs[A_NONCE]
                continue
            raise TurnError(code, err[4:].decode(errors="replace"))
        raise TurnError(0, "zu viele Wiederholungen")

    def allocate(self):
        rattrs = self.request(ALLOCATE, [attr(A_TRANSPORT, struct.pack("!B3x", 17))])
        self.relayed = parse_xor_address(rattrs[A_RELAYED])
        self.mapped = parse_xor_address(rattrs[A_MAPPED]) if A_MAPPED in rattrs else None
        self.lifetime = struct.unpack("!I", rattrs[A_LIFETIME])[0]
        return self.relayed

    def permit(self, ip):
        self.request(CREATE_PERMISSION, [attr(A_PEER, xor_address(ip, 0))])

    def send(self, ip, port, data):
        msg, _ = self.message(SEND, [attr(A_PEER, xor_address(ip, port)), attr(A_DATA, data)], auth=False)
        self.sock.send(msg) if self.way == "udp" else self.sock.sendall(msg)

    def receive_data(self):
        while True:
            kind, _, attrs = parse(self.recv_message())
            if kind == DATA:
                return parse_xor_address(attrs[A_PEER]), attrs[A_DATA]

    def release(self):
        try:
            self.request(REFRESH, [attr(A_LIFETIME, struct.pack("!I", 0))])
        except (TurnError, OSError):
            pass
        self.sock.close()


def credentials(lifetime=3600, name="e2e", secret=None):
    secret = secret if secret is not None else open(SECRET_FILE).read().strip()
    username = f"{int(time.time()) + lifetime}:{name}"
    password = base64.b64encode(hmac.new(secret.encode(), username.encode(), hashlib.sha1).digest()).decode()
    return username, password


def relay_roundtrip(client, peer_ip):
    """Peer auf peer_ip empfängt vom Relay und antwortet; der Client bekommt die Antwort als Daten-Indication."""
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.bind((peer_ip, 0))
    peer.settimeout(10)
    client.permit(peer_ip)
    client.send(peer_ip, peer.getsockname()[1], b"havora-e2e-hin")
    data, source = peer.recvfrom(2048)
    if data != b"havora-e2e-hin" or source != client.relayed:
        raise ValueError(f"Peer bekam {data!r} von {source}, erwartet vom Relay {client.relayed}")
    peer.sendto(b"havora-e2e-zurueck", source)
    (ip, port), back = client.receive_data()
    if back != b"havora-e2e-zurueck" or (ip, port) != peer.getsockname():
        raise ValueError(f"Antwort {back!r} von {ip}:{port}")
    peer.close()
    print(f"OK Weiterleitung über {client.relayed[0]}:{client.relayed[1]} zu {peer_ip} und zurück")


def main(argv):
    cmd, way, rest = argv[0], argv[1], argv[2:]
    peer = rest[rest.index("--peer") + 1] if "--peer" in rest else None
    if cmd in ("allocate", "denied"):
        client = Client(way, *credentials())
        relayed = client.allocate()
        print(f"OK Allocate über {way} ({ADDR}:{PORTS[way]}): Relay {relayed[0]}:{relayed[1]}, "
              f"Lebensdauer {client.lifetime}s, gesehen als {client.mapped}")
        if cmd == "allocate" and peer:
            relay_roundtrip(client, peer)
        if cmd == "denied":
            for ip in rest:
                try:
                    client.permit(ip)
                except TurnError as e:
                    if e.code != 403:
                        raise
                    print(f"OK {ip} abgewiesen ({e})")
                    continue
                raise SystemExit(f"FEHLER: Weiterleitung zu {ip} erlaubt")
        client.release()
    elif cmd in ("expired", "wrong"):
        creds = credentials(-60) if cmd == "expired" else credentials(secret="falsches-secret")
        client = Client(way, *creds)
        try:
            client.allocate()
        except TurnError as e:
            if e.code != 401:
                raise
            print(f"OK {'abgelaufener' if cmd == 'expired' else 'falscher'} Zugang über {way} abgewiesen ({e})")
            return 0
        raise SystemExit(f"FEHLER: {cmd}: Allocate gelang")
    elif cmd == "synapse":
        token = open(rest[0]).read().strip()
        ctx = ssl.create_default_context(cafile=CA)
        req = urllib.request.Request(f"https://{ADDR}/_matrix/client/v3/voip/turnServer",
                                     headers={"Authorization": f"Bearer {token}", "Host": f"matrix.{DOMAIN}"})

        # Name für SNI und Prüfung: matrix.<domain>, verbunden mit ADDR
        class Conn(urllib.request.HTTPSHandler):
            def https_open(self, r):
                import http.client

                class C(http.client.HTTPSConnection):
                    def connect(s):
                        sock = socket.create_connection((ADDR, 443), timeout=10)
                        s.sock = ctx.wrap_socket(sock, server_hostname=f"matrix.{DOMAIN}")
                return self.do_open(C, r)
        data = json.load(urllib.request.build_opener(Conn()).open(req, timeout=15))
        expected = [f"turn:{HOST}:3478?transport=udp", f"turn:{HOST}:3478?transport=tcp",
                    f"turns:{HOST}:443?transport=tcp"]
        if data.get("uris") != expected:
            raise SystemExit(f"FEHLER: URIs {data.get('uris')}")
        expiry = int(data["username"].split(":", 1)[0])
        if not 0 < expiry - time.time() <= 86400 + 60 or data["ttl"] != 86400:
            raise SystemExit(f"FEHLER: Laufzeit {data['ttl']}, Ablauf {expiry}")
        print(f"OK Synapse: {len(data['uris'])} URIs, Laufzeit {data['ttl']}s, Benutzer {data['username']}")
        client = Client(way, data["username"], data["password"])
        relayed = client.allocate()
        print(f"OK Allocate über {way} mit dem Zugang von Synapse: Relay {relayed[0]}:{relayed[1]}")
        if peer:
            relay_roundtrip(client, peer)
        client.release()
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (TurnError, OSError, ValueError, KeyError) as e:
        print(f"FEHLER: {type(e).__name__}: {e}")
        sys.exit(1)
