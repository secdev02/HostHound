#!/usr/bin/env python3
"""Module context passed to HostHound analyzer plugins."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import networkx as nx

RISK_WEIGHT = {
    "critical": 1,
    "high": 2,
    "medium": 4,
    "low": 8,
    "info": 16,
    None: 16,
}


@dataclass
class AnalysisContext:
    graph: nx.MultiDiGraph
    collections: List[Dict[str, Any]]
    module: Dict[str, Any]
    findings: List[Dict[str, Any]] = field(default_factory=list)
    edge_counter: int = 0

    @property
    def module_name(self) -> str:
        return str(self.module.get("name", "unknown"))

    def node(self, node_id: str, *, type: str = "Unknown", label: Optional[str] = None, **properties: Any) -> str:
        if self.graph.has_node(node_id):
            existing = self.graph.nodes[node_id]
            existing.setdefault("properties", {}).update(properties)
            if type != "Unknown":
                existing["type"] = existing.get("type") or type
            if label:
                existing["label"] = existing.get("label") or label
        else:
            self.graph.add_node(node_id, id=node_id, type=type, label=label or node_id, properties=dict(properties))
        return node_id

    def edge(self, source: str, target: str, *, type: str, label: Optional[str] = None,
             risk: str = "info", evidence: str = "", derived: bool = True,
             **properties: Any) -> str:
        if source not in self.graph:
            self.node(source)
        if target not in self.graph:
            self.node(target)
        edge_id = f"plugin:{self.module_name}:{self.edge_counter}"
        self.edge_counter += 1
        self.graph.add_edge(
            source,
            target,
            key=edge_id,
            id=edge_id,
            type=type,
            label=label or type,
            risk=risk,
            weight=RISK_WEIGHT.get(risk, 16),
            evidence=evidence,
            properties=dict(properties),
            sourceModule=self.module_name,
            derived=derived,
        )
        return edge_id

    def finding(self, *, severity: str, title: str, description: str, evidence: str = "",
                remediation: str = "", related: Optional[List[str]] = None, **extra: Any) -> None:
        item = {
            "severity": severity,
            "title": title,
            "description": description,
            "evidence": evidence,
            "remediation": remediation,
            "related": related or [],
            "sourceModule": self.module_name,
        }
        item.update(extra)
        self.findings.append(item)
