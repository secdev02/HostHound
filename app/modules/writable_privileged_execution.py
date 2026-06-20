MODULE = {
    "name": "builtin.writable_privileged_execution",
    "kind": "analyzer",
    "version": "1.0.0",
    "description": "Derives escalation paths when a principal can write code or config executed by a privileged runtime.",
    "tags": ["windows", "services", "scheduled-tasks", "permissions"],
}

PRIVILEGED_TERMS = ("system", "administrator", "administrators", "localservice", "networkservice")


def _is_privileged(label: str) -> bool:
    lowered = label.lower()
    return any(term in lowered for term in PRIVILEGED_TERMS)


def analyze(ctx):
    graph = ctx.graph
    for principal, controlled, write_data in list(graph.edges(data=True)):
        if write_data.get("type") not in {"CAN_WRITE", "CAN_MODIFY", "CAN_CONTROL"}:
            continue
        for runtime, _, exec_data in list(graph.in_edges(controlled, data=True)):
            if exec_data.get("type") not in {"EXECUTES", "LOADS", "USES_CONFIG"}:
                continue
            for _, run_as, run_data in list(graph.out_edges(runtime, data=True)):
                if run_data.get("type") != "RUNS_AS":
                    continue
                run_as_label = graph.nodes[run_as].get("label", run_as)
                if not _is_privileged(run_as_label):
                    continue
                evidence = f"{principal} can modify {controlled}; {runtime} {exec_data.get('type')} it and runs as {run_as_label}."
                ctx.edge(principal, run_as, type="CAN_ESCALATE_TO", label="can escalate to", risk="critical", evidence=evidence, via=runtime, controlled=controlled)
                ctx.finding(
                    severity="critical",
                    title="Writable privileged execution path",
                    description="A non-privileged principal can modify something that is executed or loaded by a privileged runtime.",
                    evidence=evidence,
                    remediation="Restrict write permissions, move privileged executables/configs to admin-owned paths, and restart the affected service/task after validation.",
                    related=[principal, controlled, runtime, run_as],
                )
