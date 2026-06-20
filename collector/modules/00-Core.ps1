function Invoke-HostHoundModule {
  param([Parameter(Mandatory)]$Context)

  $nodes = @()
  $edges = @()
  $findings = @()

  $hostId = & $Context.Helpers.NewNodeId "Host" $Context.Hostname
  $systemId = & $Context.Helpers.NewNodeId "Principal" "NT AUTHORITY\SYSTEM"
  $adminsId = & $Context.Helpers.NewNodeId "Group" "BUILTIN\Administrators"
  $usersId = & $Context.Helpers.NewNodeId "Group" "BUILTIN\Users"

  $os = $null
  try { $os = Get-CimInstance Win32_OperatingSystem } catch {}

  $nodes += (& $Context.Helpers.NewNode "Host" $Context.Hostname $Context.Hostname @{
    os = $(if ($os) { $os.Caption } else { $null })
    version = $(if ($os) { $os.Version } else { $null })
  })
  $nodes += (& $Context.Helpers.NewNode "Principal" "NT AUTHORITY\SYSTEM" "SYSTEM" @{})
  $nodes += (& $Context.Helpers.NewNode "Group" "BUILTIN\Administrators" "Administrators" @{})
  $nodes += (& $Context.Helpers.NewNode "Group" "BUILTIN\Users" "Users" @{})

  $edges += (& $Context.Helpers.NewEdge $systemId $hostId "LOCAL_ADMIN_ON" "local admin on" "critical" "SYSTEM has full local control." @{})
  $edges += (& $Context.Helpers.NewEdge $adminsId $hostId "LOCAL_ADMIN_ON" "local admin on" "critical" "Administrators group has local admin control." @{})

  return [ordered]@{
    metadata = @{ name = "Core"; version = "0.2.0"; category = "identity" }
    nodes = $nodes
    edges = $edges
    findings = $findings
  }
}
