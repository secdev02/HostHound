MODULE = {
    "name": "builtin.dangerous_token_privileges",
    "kind": "analyzer",
    "version": "1.0.0",
    "description": "Flags Windows token privileges that are commonly relevant to local privilege escalation analysis.",
    "tags": ["windows", "tokens", "privileges"],
}

DANGEROUS = {
    "SeImpersonatePrivilege": "Impersonation paths may allow SYSTEM-level abuse when a coercion or privileged service interaction is present.",
    "SeAssignPrimaryTokenPrivilege": "Can be relevant to token assignment abuse when paired with process creation capability.",
    "SeDebugPrivilege": "Can allow inspection or manipulation of privileged processes.",
    "SeBackupPrivilege": "Can allow reading sensitive files such as SAM/SYSTEM hives for offline credential recovery.",
    "SeRestorePrivilege": "Can allow replacing protected files in some configurations.",
    "SeTakeOwnershipPrivilege": "Can allow taking ownership of protected resources and changing access.",
}


def analyze(ctx):
    graph = ctx.graph
    for principal, privilege, data in list(graph.edges(data=True)):
        if data.get("type") != "HAS_TOKEN_PRIVILEGE":
            continue
        label = graph.nodes[privilege].get("label", privilege)
        priv_name = label.split(":")[-1]
        if priv_name not in DANGEROUS:
            continue
        ctx.finding(
            severity="high" if priv_name in {"SeImpersonatePrivilege", "SeDebugPrivilege"} else "medium",
            title=f"Dangerous token privilege: {priv_name}",
            description=DANGEROUS[priv_name],
            evidence=f"{principal} has {priv_name} in its token or collected privilege set.",
            remediation="Review whether the account needs this privilege. Remove unnecessary rights through local/group policy and validate service account design.",
            related=[principal, privilege],
        )
