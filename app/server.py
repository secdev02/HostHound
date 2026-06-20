#!/usr/bin/env python3
"""HostHound graph application.

Defensive local privilege-escalation graph explorer.

The server is entirely Python: Flask + NetworkX + Python analyzer modules.
Community checks can be added as .py files in app/modules or in any --plugin-dir.

Usage:
    python server.py --input ../samples/sample-windows.json
    python server.py --input ../collections/host1.json --input ../collections/host2.json
    python server.py --input ../collections --plugin-dir ../community-modules
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import networkx as nx
from flask import Flask, abort, jsonify, request, send_from_directory

from hosthound.context import AnalysisContext, RISK_WEIGHT
from hosthound.plugins import LoadedModule, discover_modules
from hosthound.opengraph import collections_to_opengraph, write_opengraph

APP_DIR = Path(__file__).resolve().parent
STATIC_DIR = APP_DIR / "static"
BUILTIN_MODULE_DIR = APP_DIR / "modules"

GRAPH = nx.MultiDiGraph()
RAW_DATA: Dict[str, Any] = {}
RAW_COLLECTIONS: List[Dict[str, Any]] = []
INPUT_PATHS: List[str] = []
LOADED_MODULES: List[LoadedModule] = []
PLUGIN_FINDINGS: List[Dict[str, Any]] = []
PLUGIN_DIRS: List[str] = []


def iter_input_paths(paths: Iterable[str]) -> List[Path]:
    resolved: List[Path] = []
    for item in paths:
        p = Path(item).resolve()
        if p.is_dir():
            resolved.extend(sorted(p.glob("*.json")))
        elif p.exists():
            resolved.append(p)
        else:
            raise FileNotFoundError(p)
    return resolved


def merge_properties(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(existing or {})
    merged.update(incoming or {})
    return merged


def load_hosthound(paths: Iterable[str | Path], plugin_dirs: Optional[Iterable[str | Path]] = None) -> None:
    global GRAPH, RAW_DATA, RAW_COLLECTIONS, INPUT_PATHS, LOADED_MODULES, PLUGIN_FINDINGS, PLUGIN_DIRS
    input_paths = iter_input_paths([str(p) for p in paths])
    if not input_paths:
        raise FileNotFoundError("No HostHound JSON input files found")

    plugin_roots = [BUILTIN_MODULE_DIR]
    for p in plugin_dirs or []:
        plugin_roots.append(Path(p))
    PLUGIN_DIRS = [str(p) for p in plugin_roots]
    LOADED_MODULES = discover_modules(plugin_roots)
    PLUGIN_FINDINGS = []

    INPUT_PATHS = [str(p) for p in input_paths]
    RAW_COLLECTIONS = []
    graph = nx.MultiDiGraph()
    edge_index = 0

    for input_path in input_paths:
        data = json.loads(input_path.read_text(encoding="utf-8-sig"))
        data.setdefault("_input_path", str(input_path))
        RAW_COLLECTIONS.append(data)
        host_name = data.get("host", {}).get("name", input_path.stem)

        for node in data.get("nodes", []):
            node_id = node.get("id")
            if not node_id:
                node_type = node.get("type", "Unknown")
                node_key = node.get("key", node.get("label", "unknown"))
                node_id = f"{node_type}:{node_key}"
            incoming_props = merge_properties(node.get("properties", {}), {
                "host": host_name,
                "input_path": str(input_path),
                "sourceModules": node.get("sourceModules", []),
            })
            if graph.has_node(node_id):
                current = graph.nodes[node_id]
                current["properties"] = merge_properties(current.get("properties", {}), incoming_props)
            else:
                graph.add_node(
                    node_id,
                    id=node_id,
                    type=node.get("type", "Unknown"),
                    label=node.get("label", node_id),
                    properties=incoming_props,
                )

        for edge in data.get("edges", []):
            source = edge.get("source")
            target = edge.get("target")
            if not source or not target:
                continue
            if source not in graph:
                graph.add_node(source, id=source, type="Unknown", label=source, properties={"host": host_name})
            if target not in graph:
                graph.add_node(target, id=target, type="Unknown", label=target, properties={"host": host_name})
            risk = edge.get("risk", "info")
            graph.add_edge(
                source,
                target,
                key=f"raw:{edge_index}",
                id=f"edge:{edge_index}",
                type=edge.get("type", "RELATED_TO"),
                label=edge.get("label", edge.get("type", "RELATED_TO")),
                risk=risk,
                weight=RISK_WEIGHT.get(risk, 16),
                evidence=edge.get("evidence", ""),
                properties=merge_properties(edge.get("properties", {}), {
                    "host": host_name,
                    "input_path": str(input_path),
                    "sourceModule": edge.get("sourceModule", edge.get("module")),
                }),
                sourceModule=edge.get("sourceModule", edge.get("module")),
                derived=False,
            )
            edge_index += 1

    run_python_modules(graph)
    RAW_DATA = RAW_COLLECTIONS[0] if len(RAW_COLLECTIONS) == 1 else {"schema": "hosthound.aggregate.v1", "collections": RAW_COLLECTIONS}
    GRAPH = graph


def run_python_modules(graph: nx.MultiDiGraph) -> None:
    global PLUGIN_FINDINGS
    PLUGIN_FINDINGS = []
    for loaded in LOADED_MODULES:
        if not loaded.enabled or loaded.module is None or loaded.error:
            continue
        ctx = AnalysisContext(graph=graph, collections=RAW_COLLECTIONS, module=loaded.metadata)
        try:
            loaded.module.analyze(ctx)  # type: ignore[union-attr]
            PLUGIN_FINDINGS.extend(ctx.findings)
        except Exception as exc:  # keep the server alive when a community module breaks
            loaded.enabled = False
            loaded.error = f"Runtime error in analyze(ctx): {exc}"


def edge_to_api(source: str, target: str, key: str, data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": data.get("id", f"{source}->{target}:{key}"),
        "source": source,
        "target": target,
        "type": data.get("type"),
        "label": data.get("label"),
        "risk": data.get("risk"),
        "evidence": data.get("evidence"),
        "properties": data.get("properties", {}),
        "sourceModule": data.get("sourceModule") or data.get("properties", {}).get("sourceModule"),
        "derived": data.get("derived", False),
    }


def shortest_edge_between(source: str, target: str) -> Dict[str, Any]:
    candidates = []
    for key, data in GRAPH[source][target].items():
        candidates.append((data.get("weight", 16), key, data))
    _, key, data = sorted(candidates, key=lambda item: item[0])[0]
    return edge_to_api(source, target, key, data)


def query_graph_view() -> nx.DiGraph:
    view = nx.DiGraph()
    for node, data in GRAPH.nodes(data=True):
        view.add_node(node, **data)
    for source, target, data in GRAPH.edges(data=True):
        weight = data.get("weight", 16)
        if view.has_edge(source, target):
            if weight < view[source][target].get("weight", 16):
                view[source][target]["weight"] = weight
        else:
            view.add_edge(source, target, weight=weight)
    return view


def path_to_api(path: List[str]) -> Dict[str, Any]:
    edges = []
    score = 0
    for source, target in zip(path, path[1:]):
        edge = shortest_edge_between(source, target)
        edges.append(edge)
        score += RISK_WEIGHT.get(edge.get("risk"), 16)
    return {
        "score": score,
        "nodes": [GRAPH.nodes[n] for n in path],
        "edges": edges,
        "explanation": explain_path(edges),
    }


def explain_path(edges: List[Dict[str, Any]]) -> List[str]:
    lines = []
    for edge in edges:
        s = GRAPH.nodes[edge["source"]].get("label", edge["source"])
        t = GRAPH.nodes[edge["target"]].get("label", edge["target"])
        module = edge.get("sourceModule") or "unknown"
        lines.append(f"{s} --{edge['type']}--> {t}: {edge.get('evidence') or 'No evidence text.'} [module: {module}]")
    return lines


app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


@app.route("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/api/health")
def health() -> Dict[str, Any]:
    return {
        "ok": True,
        "server": "python-flask",
        "collections": len(RAW_COLLECTIONS),
        "inputs": INPUT_PATHS,
        "pluginDirs": PLUGIN_DIRS,
        "modules": len(LOADED_MODULES),
        "nodes": GRAPH.number_of_nodes(),
        "edges": GRAPH.number_of_edges(),
    }


@app.route("/api/modules")
def modules() -> Dict[str, Any]:
    observed: Dict[str, Dict[str, Any]] = {}
    for collection in RAW_COLLECTIONS:
        for module in collection.get("collector", {}).get("modules", []):
            name = module.get("name", "unknown")
            observed[name] = module
    edge_counts: Dict[str, int] = {}
    for _, _, data in GRAPH.edges(data=True):
        name = data.get("sourceModule") or data.get("properties", {}).get("sourceModule") or "unknown"
        edge_counts[name] = edge_counts.get(name, 0) + 1
    return {
        "serverModules": [m.to_api() for m in LOADED_MODULES],
        "collectorModules": list(observed.values()),
        "edgeCounts": edge_counts,
    }


@app.route("/api/graph")
def graph() -> Dict[str, Any]:
    module = request.args.get("module")
    risk = request.args.get("risk")
    edges = []
    visible_node_ids = set()
    for s, t, k, d in GRAPH.edges(keys=True, data=True):
        api_edge = edge_to_api(s, t, k, d)
        if module and api_edge.get("sourceModule") != module:
            continue
        if risk and api_edge.get("risk") != risk:
            continue
        edges.append(api_edge)
        visible_node_ids.add(s)
        visible_node_ids.add(t)
    nodes = [dict(data) for node, data in GRAPH.nodes(data=True) if not module or node in visible_node_ids]
    return {"host": RAW_DATA.get("host", {}), "collections": len(RAW_COLLECTIONS), "nodes": nodes, "edges": edges}


@app.route("/api/findings")
def findings() -> Dict[str, Any]:
    module = request.args.get("module")
    raw_findings = []
    for collection in RAW_COLLECTIONS:
        for finding in collection.get("findings", []):
            if module and finding.get("sourceModule") != module:
                continue
            raw_findings.append(finding)
    plugin_findings = [f for f in PLUGIN_FINDINGS if not module or f.get("sourceModule") == module]
    if raw_findings or plugin_findings:
        return {"findings": raw_findings + plugin_findings}

    generated = []
    for s, t, _, d in GRAPH.edges(keys=True, data=True):
        if d.get("risk") in {"critical", "high"}:
            generated.append({
                "severity": d.get("risk"),
                "title": d.get("type"),
                "description": f"{s} -> {t}",
                "evidence": d.get("evidence", ""),
                "remediation": "Review and remove unnecessary privilege/control relationship.",
                "sourceModule": d.get("sourceModule"),
            })
    return {"findings": generated}


@app.route("/api/search")
def search() -> Dict[str, Any]:
    q = request.args.get("q", "").strip()
    if not q:
        abort(400, description="Missing required query parameter: q")
    query = q.lower()
    matches = []
    for _, data in GRAPH.nodes(data=True):
        haystack = f"{data.get('id')} {data.get('label')} {data.get('type')} {data.get('properties')}".lower()
        if query in haystack:
            matches.append(data)
    return {"nodes": matches[:50]}


@app.route("/api/paths")
def paths() -> Dict[str, Any]:
    source = request.args.get("source", "").strip()
    target = request.args.get("target")
    try:
        max_paths = int(request.args.get("max_paths", "5"))
    except ValueError:
        abort(400, description="max_paths must be an integer")
    max_paths = max(1, min(max_paths, 25))
    if not source:
        abort(400, description="Missing required query parameter: source")
    if source not in GRAPH:
        abort(404, description=f"Unknown source node: {source}")

    targets = [target] if target else [
        node for node, data in GRAPH.nodes(data=True)
        if data.get("type") in {"Principal", "Group", "Host"}
        and any(term in data.get("label", node).lower() for term in ["system", "administrator", "administrators"])
    ]

    query_graph = query_graph_view()
    results = []
    for tgt in targets:
        if tgt not in query_graph:
            continue
        try:
            for path in nx.shortest_simple_paths(query_graph, source, tgt, weight="weight"):
                if len(path) > 1:
                    results.append(path_to_api(path))
                if len(results) >= max_paths:
                    break
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            continue
        if len(results) >= max_paths:
            break

    results = sorted(results, key=lambda p: (p["score"], len(p["nodes"])))[:max_paths]
    return {"source": source, "target": target, "paths": results}




@app.route("/api/opengraph")
def opengraph() -> Dict[str, Any]:
    include_findings = request.args.get("include_findings", "true").lower() not in {"0", "false", "no"}
    return collections_to_opengraph(RAW_COLLECTIONS, include_findings=include_findings)

@app.route("/api/reload", methods=["POST"])
def reload_graph() -> Dict[str, Any]:
    load_hosthound(app.config["INPUT_PATHS"], app.config["PLUGIN_DIRS"])
    return jsonify(health())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", action="append", required=True, help="Path to HostHound collector JSON or directory. Can be repeated.")
    parser.add_argument("--plugin-dir", action="append", default=[], help="Additional directory of community Python analyzer modules.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--export-opengraph", help="Write BloodHound OpenGraph JSON and exit")
    parser.add_argument("--no-opengraph-findings", action="store_true", help="Do not export findings as OpenGraph nodes")
    args = parser.parse_args()

    app.config["INPUT_PATHS"] = args.input
    app.config["PLUGIN_DIRS"] = args.plugin_dir
    load_hosthound(args.input, args.plugin_dir)
    if args.export_opengraph:
        payload = collections_to_opengraph(RAW_COLLECTIONS, include_findings=not args.no_opengraph_findings)
        write_opengraph(payload, args.export_opengraph, pretty=True)
        print(f"Wrote BloodHound OpenGraph payload to {args.export_opengraph}")
        print(f"Nodes: {payload['metadata']['node_count']} Edges: {payload['metadata']['edge_count']}")
        return
    app.run(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
