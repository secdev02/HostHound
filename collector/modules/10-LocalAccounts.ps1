function Normalize-HHAccountName {
  param([string]$Name)
  if ([string]::IsNullOrWhiteSpace($Name)) { return $Name }
  return $Name.Trim()
}

function Invoke-HostHoundModule {
  param([Parameter(Mandatory)]$Context)

  $nodes = @()
  $edges = @()
  $findings = @()
  $hostId = & $Context.Helpers.NewNodeId "Host" $Context.Hostname
  $adminsId = & $Context.Helpers.NewNodeId "Group" "BUILTIN\Administrators"

  try {
    Get-LocalUser | ForEach-Object {
      $key = "$($Context.Hostname)\$($_.Name)"
      $id = & $Context.Helpers.NewNodeId "User" $key
      $nodes += (& $Context.Helpers.NewNode "User" $key $key @{
        enabled = $_.Enabled
        lastLogon = $_.LastLogon
        passwordRequired = $_.PasswordRequired
        passwordLastSet = $_.PasswordLastSet
      })
      $edges += (& $Context.Helpers.NewEdge $id $hostId "LOCAL_ACCOUNT_ON" "local account on" "info" "Local user exists on host." @{})
    }

    Get-LocalGroup | ForEach-Object {
      $groupKey = "$($Context.Hostname)\$($_.Name)"
      $nodes += (& $Context.Helpers.NewNode "Group" $groupKey $_.Name @{})
    }

    Get-LocalGroup | ForEach-Object {
      $groupName = $_.Name
      $groupKey = "$($Context.Hostname)\$groupName"
      $groupId = & $Context.Helpers.NewNodeId "Group" $groupKey
      Get-LocalGroupMember -Group $groupName | ForEach-Object {
        $principalName = Normalize-HHAccountName $_.Name
        $nodeType = if ($_.ObjectClass -eq "Group") { "Group" } else { "User" }
        $memberId = & $Context.Helpers.NewNodeId $nodeType $principalName
        $nodes += (& $Context.Helpers.NewNode $nodeType $principalName $principalName @{})
        $edges += (& $Context.Helpers.NewEdge $memberId $groupId "MEMBER_OF" "member of" "info" "$principalName is member of local group $groupName." @{})
        if ($groupName -eq "Administrators") {
          $edges += (& $Context.Helpers.NewEdge $memberId $adminsId "MEMBER_OF" "member of" "critical" "$principalName is a member of local Administrators." @{})
          $findings += (& $Context.Helpers.NewFinding "critical" "Local administrator membership" "$principalName is a member of the local Administrators group." "Get-LocalGroupMember -Group Administrators" "Validate whether this membership is required; remove unnecessary local admin rights." @{})
        }
      }
    }
  } catch {
    $findings += (& $Context.Helpers.NewFinding "low" "Local account enumeration incomplete" "Could not fully enumerate local users/groups." $_.Exception.Message "Run from a compatible PowerShell version and with sufficient permissions." @{})
  }

  return [ordered]@{ metadata = @{ name = "LocalAccounts"; version = "0.2.0"; category = "identity" }; nodes = $nodes; edges = $edges; findings = $findings }
}
