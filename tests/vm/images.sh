#!/bin/sh
# Nur E2E (tests/vm/run-e2e.sh): Images aus dem Arbeitsstand, die
# freehold-images noch nicht veröffentlicht hat (havora-proxy/caddy mit
# caddy-l4, havora-turn/coturn), liegen unsigniert in der Test-Registry unter
# turn-e2e/…. Podman zieht sie dort statt unter dem kanonischen Namen;
# erzwingt policy.json Signaturen, gilt für genau diese zwei eine Ausnahme.
# Ohne Argument: nichts tun (Images aus freehold-images).
set -eu
[ "${1:-}" = override ] || exit 0
cat >/etc/containers/registries.conf.d/98-e2e-turn.conf <<C
# Nur E2E havora-turn: unveröffentlichte Images aus der Test-Registry
[[registry]]
prefix = "registry.havora-it.de/havora-proxy/caddy"
location = "registry.havora-it.de/turn-e2e/havora-proxy/caddy"
insecure = true

[[registry]]
prefix = "registry.havora-it.de/havora-turn/coturn"
location = "registry.havora-it.de/turn-e2e/havora-turn/coturn"
insecure = true
C
python3 - <<'PY'
import json
path = "/etc/containers/policy.json"
p = json.load(open(path))
docker = p.setdefault("transports", {}).setdefault("docker", {})
if any(k.startswith("registry.havora-it.de") for k in docker):
    for name in ("havora-proxy/caddy", "havora-turn/coturn"):
        for prefix in ("registry.havora-it.de/", "registry.havora-it.de/turn-e2e/"):
            docker[prefix + name] = [{"type": "insecureAcceptAnything"}]
    json.dump(p, open(path, "w"), indent=2)
    print("policy.json: Ausnahme für die Test-Images")
else:
    print("policy.json: keine Signaturpflicht für registry.havora-it.de")
PY
