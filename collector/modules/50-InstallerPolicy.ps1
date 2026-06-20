function Invoke-HostHoundModule {
  param([Parameter(Mandatory)]$Context)

  $nodes = @()
  $edges = @()
  $findings = @()
  $usersId = & $Context.Helpers.NewNodeId "Group" "BUILTIN\Users"
  $systemId = & $Context.Helpers.NewNodeId "Principal" "NT AUTHORITY\SYSTEM"

  try {
    $aeuPaths = @(
      "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer",
      "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"
    )
    $aeu = @{}
    foreach ($path in $aeuPaths) {
      if (Test-Path $path) {
        $props = Get-ItemProperty $path
        $aeu[$path] = $props.AlwaysInstallElevated
      }
    }
    if ($aeu.Values -contains 1 -and $aeu.Count -ge 2) {
      $policyId = & $Context.Helpers.NewNodeId "Policy" "AlwaysInstallElevated"
      $nodes += (& $Context.Helpers.NewNode "Policy" "AlwaysInstallElevated" "AlwaysInstallElevated" @{ values = $aeu })
      $edges += (& $Context.Helpers.NewEdge $usersId $policyId "CAN_TRIGGER_POLICY" "can trigger policy" "critical" "AlwaysInstallElevated appears enabled in HKLM and HKCU policy locations." @{ values = $aeu })
      $edges += (& $Context.Helpers.NewEdge $policyId $systemId "CAN_ESCALATE_TO" "can escalate to" "critical" "Windows Installer elevation policy can allow MSI installs with elevated privileges." @{})
      $findings += (& $Context.Helpers.NewFinding "critical" "AlwaysInstallElevated policy enabled" "AlwaysInstallElevated appears enabled in both machine and user policy scopes." ($aeu | ConvertTo-Json -Compress) "Set AlwaysInstallElevated to 0 or remove the policy in both HKLM and HKCU." @{ values = $aeu })
    }
  } catch {}

  return [ordered]@{ metadata = @{ name = "InstallerPolicy"; version = "0.2.0"; category = "policy" }; nodes = $nodes; edges = $edges; findings = $findings }
}
