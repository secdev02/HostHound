function Test-HHPrincipalCanWritePath {
  param([string]$Path)
  $writable = @()
  try {
    if (-not (Test-Path -LiteralPath $Path)) { return $writable }
    $acl = Get-Acl -LiteralPath $Path
    foreach ($ace in $acl.Access) {
      $rights = [string]$ace.FileSystemRights
      $allow = $ace.AccessControlType -eq "Allow"
      $canWrite = $rights -match "Write|Modify|FullControl|CreateFiles|AppendData|WriteData|WriteAttributes|WriteExtendedAttributes|ChangePermissions|TakeOwnership"
      if ($allow -and $canWrite) {
        $principal = [string]$ace.IdentityReference
        if ($principal -match "Everyone|Authenticated Users|Users|Domain Users|INTERACTIVE|BUILTIN\\Users") {
          $writable += [ordered]@{ principal = $principal; rights = $rights }
        }
      }
    }
  } catch {}
  return $writable
}

function Invoke-HostHoundModule {
  param([Parameter(Mandatory)]$Context)

  $nodes = @()
  $edges = @()
  $findings = @()

  try {
    Get-ScheduledTask | ForEach-Object {
      $task = $_
      $taskKey = "$($task.TaskPath)$($task.TaskName)"
      $taskId = & $Context.Helpers.NewNodeId "ScheduledTask" $taskKey
      $nodes += (& $Context.Helpers.NewNode "ScheduledTask" $taskKey $taskKey @{
        state = [string]$task.State
        author = $task.Author
        userId = $task.Principal.UserId
        runLevel = [string]$task.Principal.RunLevel
      })

      $runAs = [string]$task.Principal.UserId
      $runAsId = $null
      if (-not [string]::IsNullOrWhiteSpace($runAs)) {
        $runAsId = & $Context.Helpers.NewNodeId "Principal" $runAs
        $nodes += (& $Context.Helpers.NewNode "Principal" $runAs $runAs @{})
        $edges += (& $Context.Helpers.NewEdge $taskId $runAsId "RUNS_AS" "runs as" $(if ($runAs -match "SYSTEM|Administrator|Administrators") { "critical" } else { "info" }) "Scheduled task runs as $runAs." @{})
      }

      foreach ($action in $task.Actions) {
        if (-not $action.Execute) { continue }
        $exec = [string]$action.Execute
        $fileId = & $Context.Helpers.NewNodeId "File" $exec
        $nodes += (& $Context.Helpers.NewNode "File" $exec $exec @{})
        $edges += (& $Context.Helpers.NewEdge $taskId $fileId "EXECUTES" "executes" "info" "Scheduled task action executes $exec." @{ arguments = $action.Arguments })
        $writable = Test-HHPrincipalCanWritePath -Path $exec
        foreach ($w in $writable) {
          $pId = & $Context.Helpers.NewNodeId "Principal" $w.principal
          $nodes += (& $Context.Helpers.NewNode "Principal" $w.principal $w.principal @{})
          $edges += (& $Context.Helpers.NewEdge $pId $fileId "CAN_WRITE" "can write" "critical" "$($w.principal) has $($w.rights) on scheduled task executable $exec." @{ rights = $w.rights })
          if ($runAs -match "SYSTEM|Administrator|Administrators" -and $runAsId) {
            $edges += (& $Context.Helpers.NewEdge $pId $runAsId "CAN_ESCALATE_TO" "can escalate to" "critical" "$($w.principal) can write executable run by privileged scheduled task $taskKey." @{ via = $taskId; controlled = $fileId })
            $findings += (& $Context.Helpers.NewFinding "critical" "Writable privileged scheduled task executable" "$($w.principal) can write the executable for privileged scheduled task $taskKey." "$exec rights: $($w.rights)" "Remove low-privileged write access from the scheduled task action target." @{ task = $taskKey; path = $exec })
          }
        }
      }
    }
  } catch {}

  return [ordered]@{ metadata = @{ name = "ScheduledTasks"; version = "0.2.0"; category = "scheduled_tasks" }; nodes = $nodes; edges = $edges; findings = $findings }
}
