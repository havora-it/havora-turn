"""Modul turn: Vertrag, Schema, Templates, Quadlet, coturn-config, certsync, Status.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals und
Filter), aber ohne dessen Paket: Die CI darf das private freehold-core nicht
lesen. Gegen das echte havora-core rendert tests/render.py (lokal).
"""
import configparser
import copy
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
DEFAULTS = {"credential_lifetime": "24h", "relay_ports": {"min": 20000, "max": 21999}, "user_quota": 12,
            "total_quota": 300, "max_bps": 1250000, "tls_443": True, "denied_networks": []}
CONFIG = {
    "customer": {"id": "muster", "name": "Muster & Söhne", "timezone": "Europe/Berlin"},
    "domain": {"primary": "muster.de", "hostnames": {}},
    "server": {"provider": "generic"},
    "access": {"wireguard": {"address": "10.77.0.1/24"}, "internal_networks": ["192.168.10.0/24"]},
    "proxy": {},
    "turn": copy.deepcopy(DEFAULTS),
}
FACTS = {"service_ip": "192.168.10.5", "wireguard_ip": "10.77.0.1"}
RULES = ("Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure", "RestartSec=10s", "MemoryHigh=",
         "MemoryMax=", "HealthCmd=")


def load_script(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def env(directory, config, facts=FACTS):
    def hostname(name):
        return f"{config['domain']['hostnames'].get(name, name)}.{config['domain']['primary']}"

    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True, autoescape=False)
    e.filters["network"] = lambda v: str(ipaddress.ip_interface(v).network)
    e.tests["ipv4"] = lambda v: isinstance(v, str) and ipaddress.ip_address(v).version == 4
    e.globals.update(config=config, facts=facts, module=META, home="/srv/hv/turn", hostname=hostname,
                     secret=lambda n: f"geheim-{n}",
                     # exposure() aus havora-core 0.109.0 (ADR 0042): _turn wie der wirksame Stand
                     exposure=lambda service: {"turn.turn": config.get("_turn", "public")}[service])
    return e


def render(name, config=None, quadlet=False, facts=FACTS):
    return env(MODULE / ("quadlet" if quadlet else "templates"), config or CONFIG, facts).get_template(name).render()


def configured(**turn):
    config = copy.deepcopy(CONFIG)
    for key, value in turn.items():
        if isinstance(value, dict) and key in config["turn"]:
            config["turn"][key].update(value)
        elif key in ("ipv4", "ipv6"):
            config["server"][key] = value
        else:
            config["turn"][key] = value
    return config


@pytest.fixture
def cc():
    return load_script(MODULE / "bin" / "coturn-config", "coturn_config")


@pytest.fixture
def ht():
    return load_script(ROOT / "sbin" / "havora-turn", "havora_turn")


@pytest.fixture
def st():
    return load_script(MODULE / "bin" / "status", "turn_status")


def test_module_contract():
    assert META["name"] == "turn" and META["package"] == "havora-turn" and META["tier"] == "standard"
    assert META["user"] == "hv-turn" and META["requires"] == ["host", "proxy"]
    # Name und Ports nur unter exposure (ADR 0042)
    assert META["hostnames"] == []
    (turn,) = META["exposure"]
    assert turn["id"] == "turn" and turn["class"] == "follows" and turn["hostnames"] == ["turn"]
    assert [(p["proto"], p["port"]) for p in turn["ports"]] == [
        ("udp", 3478), ("tcp", 3478), ("tcp", 5349),
        ("udp", "{{ config.turn.relay_ports.min }}-{{ config.turn.relay_ports.max }}")]
    assert turn["label"]["de"] and turn["reason"]["en"]
    assert {"name": "turn_secret", "type": "token"} in META["secrets"]
    assert META["healthchecks"] == ["havora-turn-coturn"]
    for entry in META["files"]:
        assert (MODULE / "templates" / entry["template"]).is_file()
    for entry in META["quadlets"]:
        assert (MODULE / "quadlet" / entry["file"]).is_file()
    files = {e["template"]: e for e in META["files"]}
    assert files["coturn.json.j2"]["mode"] == "0600" and files["coturn.json.j2"]["restart"] is True
    assert files["proxy-layer4.caddy.j2"]["dest"] == "/etc/havora/proxy.d/layer4/turn.caddy"
    assert files["turn.nft.j2"]["dest"] == "/etc/havora/firewall.d/50-turn.nft"
    assert META["status_checks"] == [{"run": "bin/status"}]
    assert (MODULE / "bin" / "status").stat().st_mode & 0o111
    assert (MODULE / "bin" / "coturn-config").stat().st_mode & 0o111


def test_schema():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)
    turn = SCHEMA["properties"]["turn"]
    v = jsonschema.Draft202012Validator(turn)
    assert not list(v.iter_errors({}))
    assert not list(v.iter_errors({"credential_lifetime": "12h", "denied_networks": ["203.0.113.0/24", "2001:db8::/32"]}))
    assert list(v.iter_errors({"credential_lifetime": "0h"}))
    assert list(v.iter_errors({"credential_lifetime": "24"}))
    assert list(v.iter_errors({"relay_ports": {"min": 80}}))
    assert list(v.iter_errors({"denied_networks": ["kein netz"]}))
    props = turn["properties"]
    for key, value in DEFAULTS.items():
        if key == "relay_ports":
            assert {k: p["default"] for k, p in props[key]["properties"].items()} == value
        else:
            assert props[key]["default"] == value


def test_settings_json():
    s = json.loads(render("coturn.json.j2"))
    assert s["realm"] == "turn.muster.de" and s["secret"] == "geheim-turn_secret"
    assert s["listening_port"] == 3478 and s["tls_listening_port"] == 5349
    assert s["relay_ports"] == {"min": 20000, "max": 21999}
    assert s["user_quota"] == 12 and s["total_quota"] == 300 and s["max_bps"] == 1250000
    assert s["external_ipv4"] is None and s["external_ipv6"] is None
    # WireGuard-Netz, interne Netze, Adresse der internen Dienste (AD)
    assert s["denied_networks"] == ["10.77.0.0/24", "192.168.10.0/24", "192.168.10.5/32"]
    assert s["tls_dir"] == "/srv/hv/turn/tls"
    s = json.loads(render("coturn.json.j2", configured(ipv4="203.0.113.10", denied_networks=["198.51.100.0/24"])))
    assert s["external_ipv4"] == "203.0.113.10" and s["denied_networks"][-1] == "198.51.100.0/24"
    s = json.loads(render("coturn.json.j2", facts={}))
    assert s["denied_networks"] == ["10.77.0.0/24", "192.168.10.0/24"]


def write_settings(tmp_path, **extra):
    s = json.loads(render("coturn.json.j2"))
    s["tls_dir"] = str(tmp_path / "tls")
    s.update(extra)
    path = tmp_path / "coturn.json"
    path.write_text(json.dumps(s))
    return path


def conf_lines(text):
    return [line for line in text.splitlines() if line and not line.startswith("#")]


def test_coturn_config(cc, tmp_path):
    settings = cc.load(write_settings(tmp_path))
    text = cc.build(settings, "203.0.113.10", "2001:db8::10")
    lines = conf_lines(text)
    for line in ("listening-port=3478", "tls-listening-port=5349", "min-port=20000", "max-port=21999",
                 "relay-ip=203.0.113.10", "relay-ip=2001:db8::10", "realm=turn.muster.de", "use-auth-secret",
                 "static-auth-secret=geheim-turn_secret", "user-quota=12", "total-quota=300", "max-bps=1250000",
                 "no-tcp-relay", "no-multicast-peers", "fingerprint", "log-file=stdout", "no-tls"):
        assert line in lines, line
    assert not [line for line in lines if line.startswith("external-ip")]
    # coturn ≥ 4.18 kennt no-tlsv1, no-tlsv1_1 und no-cli nicht mehr (Standard)
    assert not [line for line in lines if re.match(r"(no-tlsv1|no-cli|tlsv1|cli)\b", line)]
    denied = [line.split("=", 1)[1] for line in lines if line.startswith("denied-peer-ip=")]
    for r in ("10.0.0.0-10.255.255.255", "127.0.0.0-127.255.255.255", "100.64.0.0-100.127.255.255",
              "169.254.0.0-169.254.255.255", "172.16.0.0-172.31.255.255", "192.168.0.0-192.168.255.255",
              "224.0.0.0-255.255.255.255", "0.0.0.1-0.255.255.255", "::1", "fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
              "fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::ffff:0.0.0.0-::ffff:255.255.255.255"):
        assert r in denied, r
    # Nie 0.0.0.0 bzw. :: als Anfang: coturn ließe den Bereich dann für alle IPv4-Adressen gelten
    assert not [d for d in denied if d.split("-")[0] in ("0.0.0.0", "::")]
    # zusammengefasst: WireGuard und interne Netze liegen in 10/8 bzw. 192.168/16
    assert len(denied) == len(set(denied))
    assert not any(d.startswith("10.77.") or d.startswith("192.168.10.") for d in denied)


def test_coturn_config_nat_and_tls(cc, tmp_path):
    (tmp_path / "tls").mkdir()
    (tmp_path / "tls" / "fullchain.pem").write_text("CRT")
    (tmp_path / "tls" / "privkey.pem").write_text("KEY")
    settings = cc.load(write_settings(tmp_path, external_ipv4="198.51.100.7", external_ipv6="2001:db8::10",
                                      denied_networks=["198.51.100.128/25"]))
    lines = conf_lines(cc.build(settings, "192.168.1.20", "2001:db8::10"))
    assert "external-ip=198.51.100.7/192.168.1.20" in lines
    # gleiche Adresse: keine Zuordnung
    assert not [line for line in lines if line.startswith("external-ip=2001")]
    assert "cert=/etc/coturn/tls/fullchain.pem" in lines and "pkey=/etc/coturn/tls/privkey.pem" in lines
    assert "no-tls" not in lines
    assert "denied-peer-ip=198.51.100.128-198.51.100.255" in lines
    # ohne Route: keine relay-ip, coturn wählt selbst
    lines = conf_lines(cc.build(settings))
    assert not [line for line in lines if line.startswith(("relay-ip", "external-ip"))]


def test_coturn_config_errors(cc, tmp_path):
    with pytest.raises(cc.ConfigError):
        cc.load(write_settings(tmp_path, secret="«secret:turn_secret»"))
    with pytest.raises(cc.ConfigError):
        cc.load(write_settings(tmp_path, relay_ports={"min": 22000, "max": 21000}))
    with pytest.raises(cc.ConfigError):
        cc.load(write_settings(tmp_path, denied_networks=["kein netz"]))
    with pytest.raises(cc.ConfigError):
        cc.load(write_settings(tmp_path, external_ipv4="300.1.1.1"))
    path = write_settings(tmp_path)
    data = json.loads(path.read_text())
    del data["secret"]
    path.write_text(json.dumps(data))
    assert cc.main(["--check", str(path)]) == 1
    assert cc.main(["--check", str(write_settings(tmp_path))]) == 0


def test_coturn_config_routes(cc, tmp_path):
    def fake(out, rc=0):
        return lambda *a, **k: subprocess.CompletedProcess(a, rc, out, "")
    assert cc.route_source(4, fake('[{"dst":"9.9.9.9","gateway":"203.0.113.1","prefsrc":"203.0.113.10"}]')) \
        == "203.0.113.10"
    assert cc.route_source(6, fake("", 2)) is None
    assert cc.route_source(4, fake("kaputt")) is None
    # Ende zu Ende mit dem echten ip (soweit vorhanden): schreibt 0600
    if shutil.which("ip"):
        out = tmp_path / "turnserver.conf"
        assert cc.main([str(write_settings(tmp_path)), str(out)]) == 0
        assert oct(out.stat().st_mode & 0o777) == "0o600"
        assert "use-auth-secret" in out.read_text()


def test_quadlet():
    text = render("havora-turn-coturn.container", quadlet=True)
    p = configparser.ConfigParser(strict=False, interpolation=None)
    p.optionxform = str
    p.read_string(text)
    c = p["Container"]
    for rule in RULES:
        assert rule in text, rule
    assert c["Image"] == "registry.havora-it.de/havora-turn/coturn:4.18"
    assert c["ContainerName"] == "havora-turn-coturn" and c["Network"] == "host"
    assert c["ReadOnly"] == "true" and c["DropCapability"] == "all" and c["NoNewPrivileges"] == "true"
    # Einzige Capability: nötig für die Datei-Capability von turnserver
    assert c["AddCapability"] == "NET_BIND_SERVICE"
    assert c["AutoUpdate"] == "registry" and c["LogDriver"] == "journald" and c["LogOpt"] == "tag=coturn"
    assert c["Entrypoint"] == "/usr/bin/turnserver" and c["UserNS"] == "keep-id:uid=65534,gid=65534"
    assert "PublishPort" not in c and "geheim-" not in text
    assert "coturn-config %h/coturn.json %h/etc/turnserver.conf" in text
    assert "ExecReload=/usr/bin/podman kill --signal USR2 havora-turn-coturn" in text


def test_firewall_snippet():
    text = render("turn.nft.j2")
    # Freigaben aus exposure (30-exposure.nft von havora-core)
    assert "add element" not in text
    assert 'add rule inet host output oifname "lo" udp sport 20000-21999 udp dport != @public_udp drop' in text
    text = render("turn.nft.j2", configured(relay_ports={"min": 40000, "max": 40999}))
    assert "40000-40999" in text and "20000" not in text
    # Gegen eine nachgebaute Tabelle inet host prüfen (nft -c, braucht Rechte)
    if shutil.which("nft"):
        table = ("table inet host {\n set public_tcp { type inet_service; flags interval; auto-merge; }\n"
                 " set public_udp { type inet_service; flags interval; auto-merge; }\n"
                 " chain output { type filter hook output priority filter; policy accept; }\n}\n")
        result = subprocess.run(["nft", "-c", "-f", "-"], input=table + render("turn.nft.j2"),
                                capture_output=True, text=True)
        if "Operation not permitted" not in result.stderr:
            assert result.returncode == 0, result.stderr


def test_proxy_layer4():
    text = render("proxy-layer4.caddy.j2")
    assert "@havora_turn tls sni turn.muster.de" in text
    assert "proxy tcp/127.0.0.1:5349" in text
    config = configured()
    config["domain"]["hostnames"] = {"turn": "relay"}
    assert "tls sni relay.muster.de" in render("proxy-layer4.caddy.j2", config)
    text = render("proxy-layer4.caddy.j2", configured(tls_443=False))
    assert "@havora_turn" not in text and "proxy" not in text.split("–", 1)[1]
    # TURN intern (kein öffentlicher Dienst braucht es): keine Durchreichung auf 443
    text = render("proxy-layer4.caddy.j2", dict(configured(), _turn="internal"))
    assert "@havora_turn" not in text and "TURN nur intern" in text


def test_status_and_certsync_conf():
    env_text = render("status.env.j2")
    assert "TURN_HOST=turn.muster.de" in env_text and "TLS_443=1" in env_text and "RELAY_MIN=20000" in env_text
    assert "TLS_443=0" in render("status.env.j2", configured(tls_443=False))
    assert "EXPOSURE=public" in env_text
    internal = render("status.env.j2", dict(configured(), _turn="internal"))
    assert "TLS_443=0" in internal and "EXPOSURE=internal" in internal
    conf = render("certsync.conf.j2")
    assert "DOMAIN=muster.de" in conf and "HOSTNAME=turn.muster.de" in conf
    assert "TARGET=/srv/hv/turn/tls" in conf and "USER=hv-turn" in conf


def test_certsync(ht, tmp_path, monkeypatch):
    import pwd
    me = pwd.getpwuid(os.getuid()).pw_name
    caddy = tmp_path / "caddy"
    target = tmp_path / "tls"
    conf = {"DOMAIN": "muster.de", "HOSTNAME": "turn.muster.de", "CADDY_CERTIFICATES": str(caddy),
            "TARGET": str(target), "USER": me}
    calls = []
    monkeypatch.setattr(ht, "notify", lambda user, uid, restart=False: calls.append(restart))
    # ohne Wildcard: vorläufig selbst signiert, erster Start → neu starten
    assert set(ht.certsync(conf)) == {"fullchain.pem", "privkey.pem"}
    assert (target / "placeholder").exists()
    assert oct((target / "privkey.pem").stat().st_mode & 0o777) == "0o600"
    assert ht.certsync(conf) == []
    for ca, text in (("acme-a", "ALT"), ("acme-b", "NEU")):
        d = caddy / ca / "wildcard_.muster.de"
        d.mkdir(parents=True)
        (d / "wildcard_.muster.de.crt").write_text(text + "-CRT")
        (d / "wildcard_.muster.de.key").write_text(text + "-KEY")
        os.utime(d / "wildcard_.muster.de.crt", (1000 if text == "ALT" else 2000,) * 2)
    assert set(ht.certsync(conf)) == {"fullchain.pem", "privkey.pem"}
    assert (target / "fullchain.pem").read_text() == "NEU-CRT"
    assert not (target / "placeholder").exists()
    assert ht.certsync(conf) == []
    # Erst Neustart (vorher ohne Zertifikat), dann nur Neuladen
    assert calls == [True, False]


def test_notify_waits_for_start(ht, monkeypatch):
    """VM-E2E 2026-11-15: Reload während coturn noch startete (activating) ging verloren."""
    calls, states = [], ["activating", "activating", "active"]

    def run(argv, **kw):
        calls.append(argv)
        out = "active"
        if argv[-2:] == ["is-active", ht.UNIT]:
            out = states.pop(0)
        return subprocess.CompletedProcess(argv, 0, out + "\n", "")

    monkeypatch.setattr(ht.subprocess, "run", run)
    monkeypatch.setattr(ht.time, "sleep", lambda s: None)
    ht.notify("hv-turn", 980)
    assert sum(c[-2:] == ["is-active", ht.UNIT] for c in calls) == 3
    assert calls[-1][-2:] == ["try-reload-or-restart", ht.UNIT]
    # Nutzer-Manager aus: nichts
    calls.clear()
    monkeypatch.setattr(ht.subprocess, "run", lambda argv, **kw: calls.append(argv) or
                        subprocess.CompletedProcess(argv, 3, "inactive\n", ""))
    ht.notify("hv-turn", 980, restart=True)
    assert len(calls) == 1
    # Start hängt: nach START_WAIT trotzdem der Auftrag
    calls.clear()
    monkeypatch.setattr(ht.subprocess, "run", lambda argv, **kw: calls.append(argv) or
                        subprocess.CompletedProcess(argv, 0, ("activating" if "is-active" in argv and ht.UNIT in argv
                                                              else "active") + "\n", ""))
    ht.notify("hv-turn", 980, restart=True)
    assert calls[-1][-2:] == ["try-restart", ht.UNIT]
    assert len(calls) == 2 + ht.START_WAIT // ht.START_PAUSE


def test_certsync_cli(ht):
    assert ht.main([]) == 2
    if os.geteuid() != 0:
        assert ht.main(["certsync"]) == 1


class StunServer:
    """STUN-Antworten (Binding Success) über UDP, TCP und optional TLS auf 127.0.0.1."""

    def __init__(self, tls_context=None):
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.tcp = socket.socket()
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen()
        self.tls_context = tls_context
        self.tls = None
        if tls_context:
            self.tls = socket.socket()
            self.tls.bind(("127.0.0.1", 0))
            self.tls.listen()
        for target in (self._udp, lambda: self._stream(self.tcp, None), lambda: self._stream(self.tls, tls_context)):
            threading.Thread(target=target, daemon=True).start()

    @staticmethod
    def answer(data):
        return struct.pack("!HHI", 0x0101, 0, 0x2112A442) + data[8:20]

    def _udp(self):
        while True:
            data, addr = self.udp.recvfrom(2048)
            self.udp.sendto(self.answer(data), addr)

    def _stream(self, listener, ctx):
        if listener is None:
            return
        while True:
            conn, _ = listener.accept()
            try:
                if ctx:
                    conn = ctx.wrap_socket(conn, server_side=True)
                data = conn.recv(20)
                conn.sendall(self.answer(data))
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()


def status_env(tmp_path, tls_443="0"):
    (tmp_path / "status.env").write_text(f"TURN_HOST=turn.muster.de\nTLS_443={tls_443}\nRELAY_MIN=20000\nRELAY_MAX=21999\n")


def run_status(st, monkeypatch):
    out = []
    monkeypatch.setattr("builtins.print", lambda *a, **k: out.append(" ".join(map(str, a))))
    st.main()
    return out


def test_status(st, tmp_path, monkeypatch):
    # Selbst signiertes Zertifikat: erreichbar, aber nicht vertrauenswürdig → WARN
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "30", "-subj", "/CN=turn.muster.de", "-addext", "subjectAltName=DNS:turn.muster.de",
                    "-keyout", str(tmp_path / "key.pem"), "-out", str(tmp_path / "crt.pem")],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "crt.pem", tmp_path / "key.pem")
    server = StunServer(ctx)
    monkeypatch.setattr(st, "HOME", tmp_path)
    monkeypatch.setattr(st, "PORT", server.udp.getsockname()[1])
    monkeypatch.setattr(st, "TLS_PORT", server.tls.getsockname()[1])
    monkeypatch.setattr(st, "PROXY_PORT", server.tls.getsockname()[1])
    status_env(tmp_path)
    # UDP und TCP auf derselben Portnummer gibt es im Test nicht: TCP getrennt
    tcp_port = server.tcp.getsockname()[1]
    real = st.stun_stream
    monkeypatch.setattr(st, "stun_stream", lambda addr, port, name=None, verify=True:
                        real(addr, tcp_port if name is None else port, name, verify))
    out = run_status(st, monkeypatch)
    assert out[0].startswith('1 "TURN" - turn.muster.de: Zertifikat nicht vertrauenswürdig über TLS 5349'), out
    assert out[1] == '2 "TURN-Zertifikat" - kein Zertifikat (havora-turn certsync)'
    # Zertifikat als Kopie (certsync): Laufzeit
    (tmp_path / "tls").mkdir()
    shutil.copy(tmp_path / "crt.pem", tmp_path / "tls" / "fullchain.pem")
    out = run_status(st, monkeypatch)
    assert re.match(r'0 "TURN-Zertifikat" - gültig bis \S+ \((29|30) Tage\)', out[1]), out
    (tmp_path / "tls" / "placeholder").write_text("x")
    assert "selbst signiert" in run_status(st, monkeypatch)[1]
    # Ohne Prüfung des Zertifikats (vertrauenswürdig angenommen): alle Wege OK, auch 443
    status_env(tmp_path, tls_443="1")
    monkeypatch.setattr(st, "stun_stream", lambda addr, port, name=None, verify=True:
                        real(addr, tcp_port if name is None else port, name, False))
    out = run_status(st, monkeypatch)
    assert out[0] == ('0 "TURN" - turn.muster.de erreichbar über UDP 3478, TCP 3478, TLS 5349, TLS 443, '
                      'Relay UDP 20000–21999'), out


def test_status_down(st, tmp_path, monkeypatch):
    free = socket.socket()
    free.bind(("127.0.0.1", 0))
    port = free.getsockname()[1]
    free.close()
    monkeypatch.setattr(st, "HOME", tmp_path)
    monkeypatch.setattr(st, "PORT", port)
    monkeypatch.setattr(st, "TLS_PORT", port)
    monkeypatch.setattr(st, "TIMEOUT", 0.2)
    status_env(tmp_path)
    out = run_status(st, monkeypatch)
    assert out[0].startswith('2 "TURN" - turn.muster.de nicht erreichbar über UDP 3478'), out
    (tmp_path / "status.env").unlink()
    assert run_status(st, monkeypatch)[0].startswith('3 "TURN" - status.env nicht lesbar')


# --- Angriffe über Symlinks (havora.safefs): certsync läuft als root im Home
# von hv-turn bzw. liest im Speicher von hv-proxy; beide Nutzer können dort
# jeden Eintrag durch einen Symlink ersetzen. Nur als root aussagekräftig
# (CI-Container), sonst übersprungen.
ATTACKER = 65534  # nobody

needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def attack_setup(tmp_path, monkeypatch, ht):
    """Home und Caddy-Speicher gehören einem fremden Nutzer; außerhalb liegt ein Opfer."""
    home, caddy, outside = tmp_path / "home", tmp_path / "caddy", tmp_path / "outside"
    for d in (home, caddy, outside):
        d.mkdir()
    for d in (home, caddy):
        os.chown(d, ATTACKER, ATTACKER)
    victim = outside / "victim"
    victim.write_text("GEHEIM")
    conf = {"DOMAIN": "muster.de", "HOSTNAME": "turn.muster.de", "CADDY_CERTIFICATES": str(caddy),
            "TARGET": str(home / "tls"), "USER": "nobody"}
    monkeypatch.setattr(ht, "notify", lambda user, uid, restart=False: None)
    return home, caddy, outside, victim, conf


def unchanged(victim):
    st = victim.stat()
    return victim.read_text() == "GEHEIM" and (st.st_uid, st.st_mode & 0o777) == (0, 0o644)


@needs_root
def test_certsync_symlink_target(ht, tmp_path, monkeypatch):
    home, _, outside, victim, conf = attack_setup(tmp_path, monkeypatch, ht)
    (home / "tls").symlink_to(outside)
    with pytest.raises(Exception, match="Symlink"):
        ht.certsync(conf)
    assert unchanged(victim) and sorted(p.name for p in outside.iterdir()) == ["victim"]
    assert outside.stat().st_uid == 0


@needs_root
def test_certsync_symlink_files(ht, tmp_path, monkeypatch):
    home, _, outside, victim, conf = attack_setup(tmp_path, monkeypatch, ht)
    tls = home / "tls"
    tls.mkdir()
    os.chown(tls, ATTACKER, ATTACKER)
    (tls / "placeholder").symlink_to(victim)
    (tls / "privkey.pem").symlink_to(victim)
    with pytest.raises(Exception, match="Symlink"):
        ht.certsync(conf)
    assert unchanged(victim)


@needs_root
def test_certsync_symlink_in_caddy_storage(ht, tmp_path, monkeypatch):
    home, caddy, _, victim, conf = attack_setup(tmp_path, monkeypatch, ht)
    d = caddy / "acme" / "wildcard_.muster.de"
    d.mkdir(parents=True)
    (d / "wildcard_.muster.de.crt").write_text("CRT")
    (d / "wildcard_.muster.de.key").symlink_to(victim)
    for p in (caddy / "acme", d):
        os.chown(p, ATTACKER, ATTACKER)
    with pytest.raises(Exception, match="Symlink"):
        ht.certsync(conf)
    tls = home / "tls"
    assert not (tls / "privkey.pem").exists() or b"GEHEIM" not in (tls / "privkey.pem").read_bytes()
