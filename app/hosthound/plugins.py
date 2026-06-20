#!/usr/bin/env python3
"""HostHound Python module loader.

Community modules are plain Python files with:

MODULE = {
  "name": "module.name",
  "kind": "analyzer",
  "version": "0.1.0",
  "description": "..."
}

def analyze(ctx):
    ...

The server imports modules from app/modules and from any --plugin-dir paths.
"""
from __future__ import annotations

import importlib.util
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, Dict, Iterable, List, Optional


@dataclass
class LoadedModule:
    name: str
    path: str
    kind: str = "analyzer"
    version: str = "0.0.0"
    description: str = ""
    enabled: bool = True
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    module: Optional[ModuleType] = None

    def to_api(self) -> Dict[str, Any]:
        payload = dict(self.metadata or {})
        payload.update({
            "name": self.name,
            "kind": self.kind,
            "version": self.version,
            "description": self.description,
            "enabled": self.enabled,
            "path": self.path,
        })
        if self.error:
            payload["error"] = self.error
        return payload


class PluginLoadError(Exception):
    pass


def _load_python_file(path: Path) -> LoadedModule:
    spec = importlib.util.spec_from_file_location(f"hosthound_plugin_{path.stem}", path)
    if spec is None or spec.loader is None:
        raise PluginLoadError(f"Could not create import spec for {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]

    metadata = getattr(module, "MODULE", None)
    if not isinstance(metadata, dict):
        raise PluginLoadError(f"{path.name} does not define MODULE metadata")
    if not callable(getattr(module, "analyze", None)):
        raise PluginLoadError(f"{path.name} does not define analyze(ctx)")

    name = str(metadata.get("name") or path.stem)
    return LoadedModule(
        name=name,
        path=str(path),
        kind=str(metadata.get("kind", "analyzer")),
        version=str(metadata.get("version", "0.0.0")),
        description=str(metadata.get("description", "")),
        enabled=bool(metadata.get("enabled", True)),
        metadata=dict(metadata),
        module=module,
    )


def discover_modules(paths: Iterable[Path]) -> List[LoadedModule]:
    loaded: List[LoadedModule] = []
    seen_paths = set()
    for root in paths:
        root = Path(root).resolve()
        if not root.exists():
            continue
        candidates = [root] if root.is_file() else sorted(root.glob("*.py"))
        for path in candidates:
            if path.name.startswith("_") or path.suffix != ".py":
                continue
            if path.resolve() in seen_paths:
                continue
            seen_paths.add(path.resolve())
            try:
                loaded.append(_load_python_file(path))
            except Exception:
                loaded.append(LoadedModule(
                    name=path.stem,
                    path=str(path),
                    enabled=False,
                    error=traceback.format_exc(limit=4),
                ))
    return loaded
