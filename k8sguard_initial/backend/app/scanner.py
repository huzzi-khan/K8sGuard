"""Read-only, offline Kubernetes manifest security analyzer (initial iteration)."""
from __future__ import annotations
from typing import Any
import networkx as nx
import yaml
from .graph_layout import positions
from .rbac import collect_effective_access, grant_findings
from .rbac_rule_semantics import indicators_for_rule
from .rbac_grant_assessment import permission_records
from .attack_engine import capability_transitions
from .cis_checks import evaluate_static_controls
from .frameworks import annotate
from .finding_evidence import explain_findings
from .operator_references import inspect_operator_references
from .security_assessment import assess_graph
from .network_reachability import evaluate_flows
from .module_a import (
    api_group, derive_attack_paths, inspect_network_policies,
    inspect_workloads, native_kind, oid as identity, pod_containers, pod_spec, resource_namespace,
)

MAX_DOCUMENTS = 100
MAX_BYTES = 2 * 1024 * 1024


def parse_manifests(content: bytes) -> list[dict[str, Any]]:
    if len(content) > MAX_BYTES:
        raise ValueError("Manifest exceeds the 2 MiB upload limit")
    try:
        parsed = list(yaml.safe_load_all(content.decode("utf-8")))
    except (yaml.YAMLError, UnicodeError) as exc:
        raise ValueError("Invalid YAML or UTF-8 encoding") from exc
    docs = [d for d in parsed if d is not None]
    if not docs or len(docs) > MAX_DOCUMENTS:
        raise ValueError("Provide 1–100 nonempty YAML documents")
    for i, doc in enumerate(docs):
        if not isinstance(doc, dict) or not all(isinstance(doc.get(k), str) and doc[k] for k in ("apiVersion", "kind")):
            raise ValueError(f"Document {i+1} requires apiVersion and kind")
        if not isinstance(doc.get("metadata"), dict) or not isinstance(doc["metadata"].get("name"), str):
            raise ValueError(f"Document {i+1} requires metadata.name")
    return docs


def analyze(docs: list[dict[str, Any]], *, coverage: dict | None = None) -> dict[str, Any]:
    """Initial static rules and RBAC bindings graph, not a complete attack-path engine."""
    g = nx.DiGraph()
    findings: list[dict[str, Any]] = []
    def add_finding(rule, severity, obj, description, **evidence):
        findings.append({"id": f"F-{len(findings)+1:03}", "rule": rule, "severity": severity,
                         "resource": identity(obj), "description": description,
                         "evidence": {"kind": obj["kind"], "name": obj["metadata"]["name"], **evidence}})
    for obj in docs:
        node_id = identity(obj)
        g.add_node(node_id, label=obj["metadata"]["name"], kind=obj["kind"],
                   api_group=api_group(obj), namespace=resource_namespace(obj))
        uid = obj["metadata"].get("uid")
        if (obj["kind"] in {"Pod", "Job", "CronJob"} and native_kind(obj)
                and isinstance(uid, str) and uid):
            g.nodes[node_id]["uid"] = uid
    supported = [obj for obj in docs if native_kind(obj)]
    for o in supported:
        node = identity(o)
        kind = o["kind"]
        if kind in ("Role", "ClusterRole"):
            for rule in o.get("rules") or []:
                indicators = indicators_for_rule(rule)
                if 'RBAC_WILDCARD_PERMISSION' in indicators:
                    add_finding("RBAC_WILDCARD", "high", o, "Role declares wildcard API verbs, resources, or API groups")
                if 'RBAC_SECRET_READ_PERMISSION' in indicators:
                    add_finding("RBAC_SECRET_READ", "high", o, "Role declares broad access to core Kubernetes Secrets")
        if kind in ("Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob"):
            spec = pod_spec(o)
            for container, path in pod_containers(o, spec, ('containers', 'initContainers')):
                if (container.get("securityContext") or {}).get("privileged") is True:
                    name = container.get("name", "unnamed")
                    add_finding("PRIVILEGED_CONTAINER", "critical", o, f'Container {name} is privileged',
                                container=name, field=f'{path}.securityContext.privileged', value=True)
            sa = spec.get("serviceAccountName", "default")
            sa_id = f'ServiceAccount/{o["metadata"].get("namespace", "default")}/{sa}'
            g.add_node(sa_id, kind="ServiceAccount", label=sa)
            g.add_edge(node, sa_id, relation="uses_service_account")
        if kind in ("RoleBinding", "ClusterRoleBinding"):
            role = o.get("roleRef") or {}
            target = f'{role.get("kind", "Role")}/{"cluster" if role.get("kind")=="ClusterRole" else o["metadata"].get("namespace", "default")}/{role.get("name", "unknown")}'
            g.add_node(target, kind=role.get("kind", "Role"), label=role.get("name", "unknown"))
            g.add_edge(node, target, relation="grants_role")
            for subject in o.get("subjects") or []:
                ns = subject.get("namespace", o["metadata"].get("namespace", "default"))
                sub_id = f'{subject.get("kind", "Unknown")}/{ns}/{subject.get("name", "unknown")}'
                g.add_node(sub_id, kind=subject.get("kind", "Unknown"), label=subject.get("name", "unknown"))
                g.add_edge(sub_id, node, relation="bound_by")
    effective_permissions, unresolved = collect_effective_access(supported, g)
    permission_grants = permission_records(effective_permissions)
    findings.extend(grant_findings(effective_permissions))
    inspect_workloads(supported, g, findings)
    reference_links = inspect_operator_references(docs, g, findings, coverage)
    network_policies = inspect_network_policies(supported, findings)
    network_flows = evaluate_flows(supported)
    attack_paths = derive_attack_paths(effective_permissions, supported, g)
    transitions = capability_transitions(supported, effective_permissions, g)
    cis_checks = evaluate_static_controls(supported)
    result = annotate({"effective_permissions": effective_permissions, "permission_grants": permission_grants, "unresolved_references": unresolved, "resources": len(docs), "nodes": [{"id": n, **attrs} for n, attrs in g.nodes(data=True)],
            "edges": [{"source": u, "target": v, **attrs} for u, v, attrs in g.edges(data=True)],
            "findings": findings, "attack_paths": attack_paths, "attack_transitions": transitions, "cis_checks": cis_checks, "operator_references": reference_links, "network_policies": network_policies, "network_flows": network_flows,
            "limitations": ["Initial rules only: findings are capabilities, not proven exploit paths.",
                             "Offline RBAC only covers explicit ServiceAccount subjects and supplied roles; unresolved references are returned.",
                             "Pod-to-pod TCP policy allowance is evaluated for supplied Pods and ports 80/443 only; this does not establish actual connectivity, CNI enforcement or live-cluster reachability.",
                             "Operator references use documented fields and confirm targets present in the supplied snapshot.",
                             "Resource-specific checks apply to recognized API groups and kinds. Unrestricted schema-agnostic CRD discovery is outside this scanner.",
                             "CIS-aligned local checks are not official benchmark control audits; missing values are unknown, not pass.",
                             "Conditional attack transitions assume an attacker foothold and usable credentials; they do not prove exploitation.",]})
    explain_findings(findings, supported, identity)
    result = assess_graph(result)
    result["graph_layout"] = positions(result["nodes"], result["edges"])
    return result
