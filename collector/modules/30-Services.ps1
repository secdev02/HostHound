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

function Get-HHExecutableFromCommandLine {
  param([string]$CommandLine)
  if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
  $exePath = $CommandLine.Trim()
  if ($exePath.StartsWith('"')) {
    return ($exePath -replace '^"([^"]+)".*','$1')
  }
  return (($exePath -split "\s+")[0])
}

function Invoke-HostHoundModule {
  param([Parameter(Mandatory)]$Context)

  $nodes = @()
  $edges = @()
  $findings = @()

  try {
    Get-CimInstance Win32_Service | ForEach-Object {
      $svc = $_
      $svcId = & $Context.Helpers.NewNodeId "Service" $svc.Name
      $nodes += (& $Context.Helpers.NewNode "Service" $svc.Name $svc.Name @{
        displayName = $svc.DisplayName
        startName = $svc.StartName
        state = $svc.State
        startMode = $svc.StartMode
        pathName = $svc.PathName
      })

      $runAs = [string]$svc.StartName
      $runAsId = $null
      if (-not [string]::IsNullOrWhiteSpace($runAs)) {
        $runAsId = & $Context.Helpers.NewNodeId "Principal" $runAs
        $nodes += (& $Context.Helpers.NewNode "Principal" $runAs $runAs @{})
        $edges += (& $Context.Helpers.NewEdge $svcId $runAsId "RUNS_AS" "runs as" $(if ($runAs -match "LocalSystem|NT AUTHORITY\\SYSTEM") { "critical" } else { "info" }) "Service $($svc.Name) runs as $runAs." @{})
      }

      $rawPath = [string]$svc.PathName
      $exePath = Get-HHExecutableFromCommandLine $rawPath
      if (-not [string]::IsNullOrWhiteSpace($exePath)) {
        $fileId = & $Context.Helpers.NewNodeId "File" $exePath
        $nodes += (& $Context.Helpers.NewNode "File" $exePath $exePath @{})
        $edges += (& $Context.Helpers.NewEdge $svcId $fileId "EXECUTES" "executes" "info" "Service binary path: $rawPath" @{ commandLine = $rawPath })

        $isPrivileged = $runAs -match "LocalSystem|NT AUTHORITY\\SYSTEM|LocalService|NetworkService"
        if ($isPrivileged -and $rawPath -match "^\s*[^\"].*\s+.*\.exe") {
          $edges += (& $Context.Helpers.NewEdge $svcId $fileId "HAS_UNQUOTED_PATH" "has unquoted path" "medium" "Privileged service has an unquoted path containing spaces: $rawPath" @{})
          $findings += (& $Context.Helpers.NewFinding "medium" "Unquoted privileged service path" "Service $($svc.Name) appears to have an unquoted executable path containing spaces." $rawPath "Quote the service binary path and ensure parent directories are not writable by low-privileged users." @{ service = $svc.Name })
        }

        $writable = Test-HHPrincipalCanWritePath -Path $exePath
        foreach ($w in $writable) {
          $pId = & $Context.Helpers.NewNodeId "Principal" $w.principal
          $nodes += (& $Context.Helpers.NewNode "Principal" $w.principal $w.principal @{})
          $edges += (& $Context.Helpers.NewEdge $pId $fileId "CAN_WRITE" "can write" "critical" "$($w.principal) has $($w.rights) on service executable $exePath." @{ rights = $w.rights })
          if ($isPrivileged -and $runAsId) {
            $edges += (& $Context.Helpers.NewEdge $pId $runAsId "CAN_ESCALATE_TO" "can escalate to" "critical" "$($w.principal) can write executable run by privileged service $($svc.Name)." @{ via = $svcId; controlled = $fileId })
            $findings += (& $Context.Helpers.NewFinding "critical" "Writable privileged service executable" "$($w.principal) can write the executable for privileged service $($svc.Name)." "$exePath rights: $($w.rights)" "Set the service executable owner to Administrators/SYSTEM and remove write access for low-privileged principals." @{ service = $svc.Name; path = $exePath })
          }
        }
      }
    }
  } catch {
    $findings += (& $Context.Helpers.NewFinding "low" "Service enumeration incomplete" "Could not fully enumerate services." $_.Exception.Message "Run as Administrator for richer service visibility." @{})
  }

  return [ordered]@{ metadata = @{ name = "Services"; version = "0.2.0"; category = "services" }; nodes = $nodes; edges = $edges; findings = $findings }
}
