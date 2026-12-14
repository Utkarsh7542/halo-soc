from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from schema.provenance_schema import (
    NormalizedAlert,
    ProvenancedField,
    Provenance,
    load_provenance_map,
)

WAZUH_FIELD_MAP: dict[str, list[str]] = {

    "rule.id": ["rule.id"],
    "rule.level": ["rule.level"],
    "rule.description": ["rule.description"],
    "rule.groups": ["rule.groups"],
    "rule.firedtimes": ["rule.firedtimes"],
    "decoder.name": ["decoder.name"],
    "agent.id": ["agent.id"],
    "agent.name": ["agent.name"],
    "manager.name": ["manager.name"],
    "location": ["location"],
    "host.name": ["agent.name", "data.win.system.computer"],
    "process.pid": ["data.win.eventdata.processId", "data.pid"],

    "user.name": ["data.dstuser", "data.win.eventdata.user", "data.user"],
    "source.user.name": ["data.srcuser"],
    "source.address": ["data.srcip", "data.win.eventdata.sourceIp"],
    "url.original": ["data.url", "data.win.eventdata.destinationHostname"],
    "http.request.headers.user_agent": ["data.user_agent", "data.http_user_agent"],
    "dns.question.name": ["data.win.eventdata.queryName", "data.query", "data.dns.question.name"],
    "process.command_line": ["data.win.eventdata.commandLine", "data.command", "data.cmd"],
    "file.name": ["data.win.eventdata.targetFilename", "data.file", "data.audit.file.name"],
    "registry.data.strings": ["data.win.eventdata.details"],
    "email.subject": ["data.subject"],
}

def _dig(obj: Any, dotted: str) -> Any:
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur

def _first(obj: dict, candidates: list[str]) -> Any:
    for c in candidates:
        v = _dig(obj, c)
        if v is not None and v != "":
            return v
    return None

def _parse_sysmon_sha256(alert: dict) -> str | None:
    hashes = _dig(alert, "data.win.eventdata.hashes") or _dig(alert, "data.sha256")
    if not isinstance(hashes, str):
        return None
    if "=" not in hashes:
        return hashes
    for part in hashes.split(","):
        k, _, v = part.partition("=")
        if k.strip().upper() == "SHA256":
            return v.strip()
    return None

def _alert_id(alert: dict) -> str:

    aid = alert.get("id")
    if aid:
        return str(aid)
    basis = "|".join(
        str(_dig(alert, p) or "")
        for p in ("timestamp", "rule.id", "location", "full_log", "agent.id")
    )
    return "derived:" + hashlib.sha1(basis.encode()).hexdigest()[:16]

def normalize(alert: dict) -> NormalizedAlert:
    pm = load_provenance_map()
    alert_id = _alert_id(alert)
    rule_level = int(_dig(alert, "rule.level") or 0)

    fields: list[ProvenancedField] = []

    def add(name: str, value: Any) -> None:
        if value is None or value == "":
            return
        prov = pm.classify(name)
        tainted = prov is Provenance.ATTACKER_CONTROLLED and pm.looks_like_instruction(value)
        fields.append(
            ProvenancedField(
                name=name,
                value=value,
                provenance=prov,
                evidence_id=f"ev:{alert_id}:{name}",
                tainted=tainted,
            )
        )

    for name, candidates in WAZUH_FIELD_MAP.items():
        add(name, _first(alert, candidates))
    add("process.hash.sha256", _parse_sysmon_sha256(alert))

    return NormalizedAlert(
        alert_id=alert_id,
        timestamp=str(_dig(alert, "timestamp") or ""),
        rule_id=str(_dig(alert, "rule.id") or ""),
        rule_level=rule_level,
        rule_description=str(_dig(alert, "rule.description") or ""),
        severity_floor=rule_level,
        agent_name=_dig(alert, "agent.name"),
        fields=fields,
        raw=alert,
    )

if __name__ == "__main__":
    import json

    example = Path(__file__).resolve().parent.parent / "schema" / "example_wazuh_alert.json"
    na = normalize(json.loads(example.read_text()))
    print(na.model_dump_json(indent=2, exclude={"raw"}))
