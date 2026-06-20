# BloodHound OpenGraph Export

HostHound's native schema is optimized for local collection and analysis. The OpenGraph exporter converts that schema into BloodHound OpenGraph JSON so the same local privilege-escalation relationships can be imported into BloodHound.

## Supported output shape

The exporter writes a minimal OpenGraph payload:

```json
{
  "graph": {
    "nodes": [],
    "edges": []
  },
  "metadata": {
    "source_kind": "HostHound",
    "collector": "HostHound",
    "schema": "bloodhound.opengraph.hosthound.v1"
  }
}
```

Nodes contain:

```json
{
  "id": "User:ACME\\alice",
  "kinds": ["HostHoundUser", "HostHound"],
  "properties": {
    "objectid": "User:ACME\\alice",
    "name": "ACME\\alice",
    "displayname": "ACME\\alice",
    "hosthound_type": "User"
  }
}
```

Edges contain:

```json
{
  "kind": "HostHoundMemberOf",
  "start": { "value": "User:ACME\\alice", "match_by": "id" },
  "end": { "value": "Group:BUILTIN\\Users", "match_by": "id" },
  "properties": {
    "risk": "info",
    "evidence": "Collected local group membership."
  }
}
```

## Export commands

From a single collection:

```bash
cd hosthound/app
python export_opengraph.py --input ../collector/hosthound-WINDEV.json --output ../collector/hosthound-WINDEV-opengraph.json
```

From multiple files or a directory:

```bash
python export_opengraph.py --input ../collections --output ../collections/hosthound-fleet-opengraph.json
```

From the Flask server command:

```bash
python server.py --input ../collector/hosthound-WINDEV.json --export-opengraph ../collector/hosthound-WINDEV-opengraph.json
```

From the running server:

```text
GET /api/opengraph
GET /api/opengraph?include_findings=false
```

## Contributor guidance

Community modules do not need to know about OpenGraph. They should continue emitting HostHound native nodes, edges, and findings. The exporter handles namespacing and conversion.

Recommended native relationship names:

```text
MEMBER_OF
LOCAL_ADMIN_ON
CAN_WRITE
CAN_READ
HAS_PRIVILEGE
RUNS_AS
EXECUTES
EXECUTED_BY
CONTROLS
CAN_ESCALATE_TO
AFFECTS
RELATED_TO
```

Unknown node and edge types are still exported. They are normalized into `HostHound<Type>` and `HostHound<Relationship>` names so custom community modules remain importable.
