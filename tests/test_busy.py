"""module/bin/busy-allocations: Belegt-Prüfung allocations (ADR 0058, kind call)."""
import importlib.machinery
import importlib.util
import json
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


def load():
    loader = importlib.machinery.SourceFileLoader("turn_busy", str(ROOT / "module/bin/busy-allocations"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


busy = load()
# Ausgabe von ss -H -uanp (gekürzt), coturn mit Relay-Bereich 20000–21999
SS = """\
UNCONN 0 0 203.0.113.5:3478 0.0.0.0:* users:(("turnserver",pid=7,fd=12))
UNCONN 0 0 [2001:db8::5]:3478 [::]:* users:(("turnserver",pid=7,fd=13))
UNCONN 0 0 203.0.113.5:20001 0.0.0.0:* users:(("turnserver",pid=7,fd=40))
UNCONN 0 0 [2001:db8::5]:21999 [::]:* users:(("turnserver",pid=7,fd=41))
UNCONN 0 0 127.0.0.1:20500 0.0.0.0:* users:(("unbound",pid=9,fd=3))
ESTAB 0 0 203.0.113.5:3478 198.51.100.7:50000 users:(("turnserver",pid=7,fd=42))
UNCONN 0 0 203.0.113.5:22000 0.0.0.0:* users:(("turnserver",pid=7,fd=43))
UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*
"""


class Result:
    def __init__(self, stdout="", returncode=0):
        self.stdout, self.returncode = stdout, returncode


def fake_ss(stdout, returncode=0):
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return Result(stdout, returncode)
    run.calls = calls
    return run


@pytest.fixture
def home(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/turnserver.conf").write_text(
        "# Kopf\nlistening-port=3478\nmin-port=20000\nmax-port=21999\nstatic-auth-secret=geheim\n")
    return tmp_path


def run_main(capsys, home, run):
    code = busy.main([], {"HAVORA_HOME": str(home)}, run)
    return code, capsys.readouterr().out


def test_settings_from_conf_and_json(home, tmp_path_factory):
    assert busy.settings(home) == (3478, 20000, 21999)
    other = tmp_path_factory.mktemp("json")
    (other / "coturn.json").write_text(json.dumps({"listening_port": 3478, "relay_ports": {"min": 1, "max": 2}}))
    assert busy.settings(other) == (3478, 1, 2)
    assert busy.settings(tmp_path_factory.mktemp("leer")) is None


def test_settings_broken(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/turnserver.conf").write_text("listening-port=3478\n")
    with pytest.raises(busy.CheckError):
        busy.settings(tmp_path)


def test_busy(capsys, home):
    run = fake_ss(SS)
    code, out = run_main(capsys, home, run)
    assert code == 1
    assert json.loads(out) == {"busy": True, "reason": "2 Relay-Ports belegt (TURN-Allocations)", "count": 2}
    assert run.calls == [["ss", "-H", "-u", "-a", "-n", "-p"]]
    assert "geheim" not in out and out.count("\n") == 1


def test_free(capsys, home):
    lines = [line for line in SS.splitlines() if ":2000" not in line and ":21999" not in line]
    code, out = run_main(capsys, home, fake_ss("\n".join(lines)))
    assert code == 0
    assert json.loads(out) == {"busy": False, "reason": "keine aktive Allocation", "count": 0}


def test_single(capsys, home):
    ss = SS.splitlines()[0] + "\n" + SS.splitlines()[2]
    code, out = run_main(capsys, home, fake_ss(ss))
    assert code == 1 and json.loads(out)["reason"] == "1 Relay-Port belegt (TURN-Allocations)"


def test_not_running(capsys, home):
    code, out = run_main(capsys, home, fake_ss("UNCONN 0 0 127.0.0.1:20500 0.0.0.0:* users:((\"unbound\",pid=9,fd=3))\n"))
    assert code == 0 and json.loads(out) == {"busy": False, "reason": "läuft nicht", "count": 0}


def test_not_configured(capsys, tmp_path):
    run = fake_ss(SS)
    code, out = run_main(capsys, tmp_path, run)
    assert code == 0 and json.loads(out)["reason"] == "läuft nicht" and run.calls == []


def test_shared_socket_process_list(capsys, home):
    ss = SS.splitlines()[0] + "\nUNCONN 0 0 1.2.3.4:20002 0.0.0.0:* users:((\"x\",pid=1,fd=2),(\"turnserver\",pid=7,fd=3))\n"
    code, out = run_main(capsys, home, fake_ss(ss))
    assert code == 1


@pytest.mark.parametrize("run", [
    fake_ss("", returncode=1),
    lambda argv, **kw: (_ for _ in ()).throw(FileNotFoundError("ss")),
    lambda argv, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired("ss", 5)),
])
def test_unknown(capsys, home, run):
    code, out = run_main(capsys, home, run)
    assert code == 2
    data = json.loads(out)
    assert data["busy"] is True and data["reason"].startswith("nicht feststellbar")


def test_contract():
    meta = yaml.safe_load((ROOT / "module/module.yaml").read_text())
    assert meta["busy"] == [{"id": "allocations", "kind": "call", "command": ["bin/busy-allocations"],
                             "timeout": "10s"}]
    assert meta["restart"]["units"] == {"havora-turn-coturn": {"class": "window", "busy": ["allocations"]}}
    assert (ROOT / "module/bin/busy-allocations").stat().st_mode & 0o111
