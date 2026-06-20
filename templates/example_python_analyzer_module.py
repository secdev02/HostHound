"""Example HostHound community analyzer module.

Copy this file into a plugin directory, rename MODULE['name'], and run:
    python app/server.py --input samples/sample-windows.json --plugin-dir ./community-modules
"""

MODULE = {
    "name": "community.example_writable_path_review",
    "kind": "analyzer",
    "version": "0.1.0",
    "description": "Example check that reviews writable paths and emits findings.",
    "tags": ["windows", "permissions", "example"],
}


def analyze(ctx):
    for source, target, data in list(ctx.graph.edges(data=True)):
        if data.get("type") != "CAN_WRITE":
            continue
        target_node = ctx.graph.nodes.get(target, {})
        target_type = target_node.get("type", "Unknown")
        if target_type not in {"File", "Directory", "RegistryKey"}:
            continue
        ctx.finding(
            severity="medium",
            title="Writable sensitive object candidate",
            description="A principal can write to an object collected by HostHound. Review whether that object participates in privileged execution.",
            evidence=f"{source} can write {target}. Evidence: {data.get('evidence', '')}",
            remediation="Remove unnecessary write permissions or move privileged content to an admin-owned location.",
            related=[source, target],
        )
