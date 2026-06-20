function Invoke-HostHoundModule {
  param([Parameter(Mandatory)]$Context)

  $nodes = @()
  $edges = @()
  $findings = @()

  # Example only. Replace with read-only enumeration logic.
  $policyId = & $Context.Helpers.NewNodeId "Policy" "ExamplePolicy"
  $usersId = & $Context.Helpers.NewNodeId "Group" "BUILTIN\Users"

  $nodes += (& $Context.Helpers.NewNode "Policy" "ExamplePolicy" "ExamplePolicy" @{ enabled = $true })
  $edges += (& $Context.Helpers.NewEdge $usersId $policyId "CAN_TRIGGER_POLICY" "can trigger policy" "medium" "Example evidence." @{})
  $findings += (& $Context.Helpers.NewFinding "medium" "Example finding" "Example description." "Example evidence." "Example remediation." @{})

  return [ordered]@{
    metadata = @{ name = "ExamplePolicy"; version = "0.1.0"; category = "policy" }
    nodes = $nodes
    edges = $edges
    findings = $findings
  }
}
