MODULE = {
    "name": "builtin.inherited_group_edges",
    "kind": "analyzer",
    "version": "1.0.0",
    "description": "Propagates important group capabilities to members so path queries work from real user context.",
    "tags": ["windows", "identity", "groups"],
}

INHERITABLE = {"LOCAL_ADMIN_ON", "CAN_ESCALATE_TO", "CAN_WRITE", "CAN_MODIFY", "CAN_CONTROL", "CAN_TRIGGER_POLICY", "HAS_TOKEN_PRIVILEGE"}


def analyze(ctx):
    graph = ctx.graph
    for member, group, member_data in list(graph.edges(data=True)):
        if member_data.get("type") != "MEMBER_OF":
            continue
        for _, target, group_data in list(graph.out_edges(group, data=True)):
            etype = group_data.get("type")
            if etype not in INHERITABLE:
                continue
            evidence = f"{member} is a member of {group}; {group} has {etype} to {target}."
            ctx.edge(member, target, type=etype, label=f"inherits {etype}", risk=group_data.get("risk", "high"), evidence=evidence, via_group=group)
