"""BloodHound OpenGraph export helpers for HostHound.

This module converts HostHound's native collection schema into the minimal
BloodHound OpenGraph payload shape:

{
  "graph": {"nodes": [...], "edges": [...]},
  "metadata": {"source_kind": "HostHound", ...}
}

It intentionally uses no third-party OpenGraph dependency so HostHound stays
simple to install on systems where wheels are a problem.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Optional

SOURCE_KIND = "HostHound"
MAX_KINDS = 3

NODE_KIND_MAP = {
    "Host": "HostHoundHost",
    "User": "HostHoundUser",
    "Group": "HostHoundGroup",
    "Principal": "HostHoundPrincipal",
    "Process": "HostHoundProcess",
    "Service": "HostHoundService",
    "ScheduledTask": "HostHoundScheduledTask",
    "File": "HostHoundFile",
    "Directory": "HostHoundDirectory",
    "RegistryKey": "HostHoundRegistryKey",
    "Privilege": "HostHoundPrivilege",
    "Policy": "HostHoundPolicy",
    "Finding": "HostHoundFinding",
    "Unknown": "HostHoundObject",
}

# OpenGraph accepts custom edge kinds. Keep them readable and stable.
EDGE_KIND_MAP = {
    "MEMBER_OF": "HostHoundMemberOf",
    "LOCAL_ADMIN_ON": "HostHoundLocalAdminOn",
    "CAN_WRITE": "HostHoundCanWrite",
    "CAN_READ": "HostHoundCanRead",
    "HAS_PRIVILEGE": "HostHoundHasPrivilege",
    "RUNS_AS": "HostHoundRunsAs",
    "EXECUTES": "HostHoundExecutes",
    "EXECUTED_BY": "HostHoundExecutedBy",
    "CONTROLS": "HostHoundControls",
    "CAN_ESCALATE_TO": "HostHoundCanEscalateTo",
    "AFFECTS": "HostHoundAffects",
    "RELATED_TO": "HostHoundRelatedTo",
}

_PRIMITIVE = (str, int, float, bool, type(None))
_SAFE_KEY = re.compile(r"[^A-Za-z0-9_]")


def _safe_property_key(key: str) -> str:
    cleaned = _SAFE_KEY.sub("_", str(key)).strip("_")
    return cleaned or "property"


def _primitive_value(value: Any) -> Optional[Any]:
    if isinstance(value, _PRIMITIVE):
        return value
    return None


def flatten_properties(properties: Optional[Mapping[str, Any]], prefix: str = "") -> Dict[str, Any]:
    """Return OpenGraph-safe properties.

    BloodHound OpenGraph properties should be primitives or homogeneous arrays of
    primitives. HostHound can contain nested evidence dictionaries, so nested
    maps are flattened using underscore keys. Complex arrays are stringified as
    compact JSON to avoid losing evidence while preserving schema compatibility.
    """
    output: Dict[str, Any] = {}
    for raw_key, value in (properties or {}).items():
        key = _safe_property_key(f"{prefix}{raw_key}")
        primitive = _primitive_value(value)
        if primitive is not None:
            output[key] = primitive
        elif isinstance(value, Mapping):
            output.update(flatten_properties(value, prefix=f"{key}_"))
        elif isinstance(value, list):
            primitives = [_primitive_value(item) for item in value]
            if all(item is not None for item in primitives):
                # Keep empty arrays and homogeneous primitive arrays. Mixed primitive
                # arrays are converted to strings to avoid schema surprises.
                types = {type(item).__name__ for item in primitives if item is not None}
                if len(types) <= 1:
                    output[key] = primitives
                else:
                    output[key] = [str(item) for item in value]
            else:
                output[key] = json.dumps(value, separators=(",", ":"), default=str)
        else:
            output[key] = str(value)
    return output


def normalize_kind(value: Optional[str], *, is_edge: bool = False) -> str:
    if not value:
        return "HostHoundRelatedTo" if is_edge else "HostHoundObject"
    if is_edge and value in EDGE_KIND_MAP:
        return EDGE_KIND_MAP[value]
    if not is_edge and value in NODE_KIND_MAP:
        return NODE_KIND_MAP[value]
    parts = re.split(r"[^A-Za-z0-9]+", value)
    pascal = "".join(part[:1].upper() + part[1:] for part in parts if part)
    if not pascal:
        pascal = "RelatedTo" if is_edge else "Object"
    return f"HostHound{pascal}" if not pascal.startswith("HostHound") else pascal


def node_to_opengraph(node: Mapping[str, Any], host_name: str = "") -> Dict[str, Any]:
    node_id = str(node.get("id") or f"{node.get('type', 'Unknown')}:{node.get('label', 'unknown')}")
    node_type = str(node.get("type") or "Unknown")
    label = str(node.get("label") or node_id)
    kind = normalize_kind(node_type)
    properties = flatten_properties(node.get("properties", {}))
    properties.update({
        "objectid": node_id,
        "name": label,
        "displayname": label,
        "hosthound_type": node_type,
    })
    if host_name and "host" not in properties:
        properties["host"] = host_name

    # Keep HostHound as the source kind and add a specific type kind for better
    # filtering in BloodHound OpenGraph projects.
    kinds = [kind, SOURCE_KIND]
    return {"id": node_id, "kinds": kinds[:MAX_KINDS], "properties": properties}


def edge_to_opengraph(edge: Mapping[str, Any], index: int = 0, host_name: str = "") -> Optional[Dict[str, Any]]:
    source = edge.get("source")
    target = edge.get("target")
    if not source or not target:
        return None
    edge_type = str(edge.get("type") or "RELATED_TO")
    kind = normalize_kind(edge_type, is_edge=True)
    properties = flatten_properties(edge.get("properties", {}))
    properties.update({
        "hosthound_edge_id": str(edge.get("id") or f"edge:{index}"),
        "hosthound_type": edge_type,
        "label": str(edge.get("label") or edge_type),
        "risk": str(edge.get("risk") or "info"),
        "evidence": str(edge.get("evidence") or ""),
    })
    module = edge.get("sourceModule") or edge.get("module")
    if module:
        properties["sourceModule"] = str(module)
    if host_name:
        properties["host"] = host_name
    return {
        "kind": kind,
        "start": {"value": str(source), "match_by": "id"},
        "end": {"value": str(target), "match_by": "id"},
        "properties": properties,
    }


def finding_to_opengraph_node(finding: Mapping[str, Any], index: int, host_name: str = "") -> Dict[str, Any]:
    title = str(finding.get("title") or f"Finding {index}")
    finding_id = str(finding.get("id") or f"Finding:{host_name or 'host'}:{index}:{title}")
    properties = flatten_properties(finding)
    properties.update({
        "objectid": finding_id,
        "name": title,
        "displayname": title,
        "hosthound_type": "Finding",
        "severity": str(finding.get("severity") or finding.get("risk") or "info"),
    })
    if host_name:
        properties["host"] = host_name
    return {"id": finding_id, "kinds": ["HostHoundFinding", SOURCE_KIND], "properties": properties}


def collection_to_opengraph(collection: Mapping[str, Any], *, include_findings: bool = True) -> Dict[str, Any]:
    host_name = str((collection.get("host") or {}).get("name") or "")
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []

    for node in collection.get("nodes", []) or []:
        og_node = node_to_opengraph(node, host_name=host_name)
        nodes[og_node["id"]] = og_node

    # Ensure edge endpoints exist even if the native collection omitted them.
    for index, edge in enumerate(collection.get("edges", []) or []):
        for endpoint in (edge.get("source"), edge.get("target")):
            if endpoint and str(endpoint) not in nodes:
                fallback = {"id": str(endpoint), "type": "Unknown", "label": str(endpoint), "properties": {}}
                og_node = node_to_opengraph(fallback, host_name=host_name)
                nodes[og_node["id"]] = og_node
        og_edge = edge_to_opengraph(edge, index=index, host_name=host_name)
        if og_edge:
            edges.append(og_edge)

    if include_findings:
        for index, finding in enumerate(collection.get("findings", []) or []):
            finding_node = finding_to_opengraph_node(finding, index=index, host_name=host_name)
            nodes[finding_node["id"]] = finding_node
            related = finding.get("related") or finding.get("relatedNodes") or []
            if isinstance(related, list):
                for rel_index, node_id in enumerate(related):
                    if str(node_id) in nodes:
                        edges.append({
                            "kind": "HostHoundFindingRelatedTo",
                            "start": {"value": finding_node["id"], "match_by": "id"},
                            "end": {"value": str(node_id), "match_by": "id"},
                            "properties": {"host": host_name, "hosthound_edge_id": f"finding:{index}:{rel_index}"},
                        })

    return {
        "graph": {"nodes": list(nodes.values()), "edges": edges},
        "metadata": {
            "source_kind": SOURCE_KIND,
            "collector": "HostHound",
            "schema": "bloodhound.opengraph.hosthound.v1",
            "host": host_name,
            "hosthound_schema": str(collection.get("schema") or ""),
            "node_count": len(nodes),
            "edge_count": len(edges),
        },
    }


def collections_to_opengraph(collections: Iterable[Mapping[str, Any]], *, include_findings: bool = True) -> Dict[str, Any]:
    combined_nodes: Dict[str, Dict[str, Any]] = {}
    combined_edges: List[Dict[str, Any]] = []
    hosts: List[str] = []
    for collection in collections:
        converted = collection_to_opengraph(collection, include_findings=include_findings)
        for node in converted["graph"]["nodes"]:
            combined_nodes[node["id"]] = node
        combined_edges.extend(converted["graph"]["edges"])
        host = converted.get("metadata", {}).get("host")
        if host:
            hosts.append(host)

    return {
        "graph": {"nodes": list(combined_nodes.values()), "edges": combined_edges},
        "metadata": {
            "source_kind": SOURCE_KIND,
            "collector": "HostHound",
            "schema": "bloodhound.opengraph.hosthound.v1",
            "hosts": sorted(set(hosts)),
            "node_count": len(combined_nodes),
            "edge_count": len(combined_edges),
        },
    }


def read_collection(path: str | Path) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def write_opengraph(payload: Mapping[str, Any], path: str | Path, *, pretty: bool = True) -> None:
    output = json.dumps(payload, indent=2 if pretty else None, separators=None if pretty else (",", ":"))
    Path(path).write_text(output, encoding="utf-8")
