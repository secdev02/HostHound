#!/usr/bin/env python3
"""Export HostHound native JSON to BloodHound OpenGraph JSON."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import List

from hosthound.opengraph import collections_to_opengraph, read_collection, write_opengraph


def iter_input_files(inputs: List[str]) -> List[Path]:
    files: List[Path] = []
    for raw in inputs:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.glob("*.json")))
        elif path.exists():
            files.append(path)
        else:
            raise FileNotFoundError(path)
    if not files:
        raise FileNotFoundError("No JSON input files found")
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description="Convert HostHound JSON to BloodHound OpenGraph JSON")
    parser.add_argument("--input", action="append", required=True, help="HostHound JSON file or directory. Can be repeated.")
    parser.add_argument("--output", required=True, help="Output OpenGraph JSON file")
    parser.add_argument("--no-findings", action="store_true", help="Do not export findings as OpenGraph nodes")
    parser.add_argument("--compact", action="store_true", help="Write compact JSON")
    args = parser.parse_args()

    files = iter_input_files(args.input)
    collections = [read_collection(path) for path in files]
    payload = collections_to_opengraph(collections, include_findings=not args.no_findings)
    write_opengraph(payload, args.output, pretty=not args.compact)
    print(f"Wrote BloodHound OpenGraph payload to {args.output}")
    print(f"Inputs: {len(files)} Nodes: {payload['metadata']['node_count']} Edges: {payload['metadata']['edge_count']}")


if __name__ == "__main__":
    main()
