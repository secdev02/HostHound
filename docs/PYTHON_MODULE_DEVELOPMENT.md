# HostHound Python Module Development

HostHound is designed so community contributors can add WINPEAS-style checks without modifying the core server. The server portion is fully Python: Flask serves the API/UI, NetworkX stores the graph, and analyzer modules are normal `.py` files.

## Module types

### Analyzer modules

Analyzer modules run inside the Python server after collector JSON has been loaded. They are best for:

- deriving attack-path edges from raw facts;
- turning weak ACLs or policy states into findings;
- adding confidence/risk scoring;
- correlating multiple collector facts into a privilege-escalation path.

Put built-ins in `app/modules/`. Put community modules in a separate directory and load them with:

```bash
python app/server.py --input samples/sample-windows.json --plugin-dir community-modules
```

## Minimal analyzer module

```python
MODULE = {
    "name": "community.example_check",
    "kind": "analyzer",
    "version": "0.1.0",
    "description": "Example community check.",
    "tags": ["windows", "example"],
}


def analyze(ctx):
    for source, target, data in list(ctx.graph.edges(data=True)):
        if data.get("type") == "CAN_WRITE":
            ctx.finding(
                severity="medium",
                title="Writable object observed",
                description="A collected principal can write to an object.",
                evidence=f"{source} can write {target}.",
                remediation="Review the permission grant and remove it if unnecessary.",
                related=[source, target],
            )
```

## Context API

`analyze(ctx)` receives an `AnalysisContext` with:

- `ctx.graph`: a `networkx.MultiDiGraph` of all facts;
- `ctx.collections`: original HostHound JSON documents;
- `ctx.node(id, type=..., label=..., **properties)`: create/update a node;
- `ctx.edge(source, target, type=..., risk=..., evidence=..., **properties)`: add a derived edge;
- `ctx.finding(severity=..., title=..., description=..., evidence=..., remediation=..., related=[...])`: emit a finding.

Risk values should be one of:

```text
critical, high, medium, low, info
```

## Stable graph vocabulary

Recommended node types:

```text
User, Group, Principal, Host, Service, ScheduledTask, File, Directory, RegistryKey, Policy, Privilege, Process
```

Recommended edge types:

```text
MEMBER_OF
LOCAL_ADMIN_ON
RUNS_AS
EXECUTES
LOADS
USES_CONFIG
CAN_WRITE
CAN_MODIFY
CAN_CONTROL
HAS_TOKEN_PRIVILEGE
CAN_TRIGGER_POLICY
CAN_ESCALATE_TO
```

## Contribution rules

Community modules should:

1. be read-only and defensive;
2. not execute exploit payloads;
3. not change local machine state;
4. include evidence and remediation text;
5. prefer graph edges over plain text so path queries can use them;
6. fail closed: catch expected platform-specific errors and return no finding rather than crashing.

## WINPEAS-style examples

A WINPEAS-style module should usually convert a check into one or more graph facts:

- Weak service binary ACL: `Principal -> CAN_WRITE -> File -> EXECUTES <- Service -> RUNS_AS -> SYSTEM`
- Dangerous token privilege: `Principal -> HAS_TOKEN_PRIVILEGE -> Privilege:SeImpersonatePrivilege`
- Writable autorun: `Principal -> CAN_WRITE -> File -> EXECUTES <- Autorun -> RUNS_AS -> User/Admin`
- Policy issue: `Principal -> CAN_TRIGGER_POLICY -> Policy:AlwaysInstallElevated`

The built-in `builtin.writable_privileged_execution` module will derive `CAN_ESCALATE_TO` when a writable object is executed or loaded by a privileged runtime.
