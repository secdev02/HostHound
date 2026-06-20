function Invoke-HostHoundModule {
  param([Parameter(Mandatory)]$Context)

  $nodes = @()
  $edges = @()
  $findings = @()
  $dangerous = "SeImpersonatePrivilege|SeAssignPrimaryTokenPrivilege|SeBackupPrivilege|SeRestorePrivilege|SeDebugPrivilege|SeTakeOwnershipPrivilege|SeLoadDriverPrivilege|SeTcbPrivilege"

  try {
    $whoamiPriv = whoami /priv /fo csv | ConvertFrom-Csv
    $currentUserId = & $Context.Helpers.NewNodeId "User" $Context.CurrentUser
    $nodes += (& $Context.Helpers.NewNode "User" $Context.CurrentUser $Context.CurrentUser @{})
    foreach ($priv in $whoamiPriv) {
      $privName = $priv.'Privilege Name'
      $state = $priv.State
      if ([string]::IsNullOrWhiteSpace($privName)) { continue }
      $privId = & $Context.Helpers.NewNodeId "Privilege" $privName
      $risk = $(if ($privName -match $dangerous) { "high" } else { "info" })
      $nodes += (& $Context.Helpers.NewNode "Privilege" $privName $privName @{ state = $state })
      $edges += (& $Context.Helpers.NewEdge $currentUserId $privId "HAS_TOKEN_PRIVILEGE" "has token privilege" $risk "whoami /priv reports $privName as $state." @{ state = $state })
      if ($privName -match $dangerous) {
        $findings += (& $Context.Helpers.NewFinding "high" "Potentially dangerous token privilege: $privName" "$($Context.CurrentUser) has $privName in the current token. Impact depends on service context and configuration." "whoami /priv: $privName = $state" "Avoid granting broad token privileges to service accounts unless required; use least privilege." @{ privilege = $privName; state = $state })
      }
    }
  } catch {}

  return [ordered]@{ metadata = @{ name = "TokenPrivileges"; version = "0.2.0"; category = "privileges" }; nodes = $nodes; edges = $edges; findings = $findings }
}
