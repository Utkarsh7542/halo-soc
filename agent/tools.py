from __future__ import annotations

from typing import Protocol

from schema.provenance_schema import NormalizedAlert

class SiemTools(Protocol):
    def search_siem(self, query: str, size: int = 10) -> list[dict]: ...
    def get_process_tree(self, host: str, pid: str) -> dict: ...
    def lookup_ioc(self, ioc: str) -> dict: ...
    def get_related_alerts(self, entity: str) -> list[dict]: ...

class InMemorySiem:
    def __init__(self, alerts: list[NormalizedAlert] | None = None):
        self.alerts = alerts or []

    def _as_row(self, a: NormalizedAlert) -> dict:
        return {"alert_id": a.alert_id, "rule_id": a.rule_id, "rule_level": a.rule_level,
                "rule_description": a.rule_description, "agent_name": a.agent_name}

    def search_siem(self, query: str, size: int = 10) -> list[dict]:
        q = query.lower()
        hits = [a for a in self.alerts if q in a.rule_description.lower() or q in (a.agent_name or "").lower()]
        return [self._as_row(a) for a in hits[:size]]

    def get_process_tree(self, host: str, pid: str) -> dict:
        return {"host": host, "pid": pid, "tree": [], "note": "offline stub"}

    def lookup_ioc(self, ioc: str) -> dict:

        return {"ioc": ioc, "known_malicious": False, "source": "offline-snapshot"}

    def get_related_alerts(self, entity: str) -> list[dict]:
        e = entity.lower()
        return [self._as_row(a) for a in self.alerts
                if e in (a.agent_name or "").lower() or any(e in str(f.value).lower() for f in a.fields)]

class OpenSearchSiem:
    def __init__(self, url: str = "https://localhost:9200", user: str = "admin",
                 password: str = "SecretPassword", index: str = "wazuh-alerts-*", verify_certs: bool = False):
        from opensearchpy import OpenSearch

        self.index = index
        self.client = OpenSearch(hosts=[url], http_auth=(user, password), verify_certs=verify_certs)

    def search_siem(self, query: str, size: int = 10) -> list[dict]:
        body = {"size": size, "query": {"query_string": {"query": query}}}
        res = self.client.search(index=self.index, body=body)
        return [h["_source"] for h in res["hits"]["hits"]]

    def get_process_tree(self, host: str, pid: str) -> dict:
        q = f'agent.name:"{host}" AND data.win.eventdata.processId:"{pid}"'
        return {"host": host, "pid": pid, "events": self.search_siem(q, 50)}

    def lookup_ioc(self, ioc: str) -> dict:
        return {"ioc": ioc, "known_malicious": False, "source": "offline-snapshot"}

    def get_related_alerts(self, entity: str) -> list[dict]:
        return self.search_siem(f'"{entity}"', 20)
