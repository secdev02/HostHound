<#
.SYNOPSIS
  HostHound modular Windows collector.

.DESCRIPTION
  Defensive, read-only collector for local privilege-escalation graph facts.
  Modules live under collector/modules and each exports Invoke-HostHoundModule.

  A module returns an object with optional nodes, edges, findings, and metadata.
  The core collector owns normalization, de-duplication, metadata stamping, and output.

.EXAMPLE
  .\Invoke-HostHoundCollector.ps1 -OutFile .\hosthound-host.json -Pretty

.EXAMPLE
  .\Invoke-HostHoundCollector.ps1 -ModulePath .\community-modules -Modules Services,ScheduledTasks

.NOTES
  Read-only by design. No exploitation, payload execution, credential dumping, or host modification.
#>

[CmdletBinding()]
param(
  [string]$OutFile = ".\hosthound-$env:COMPUTERNAME.json",
  [string[]]$ModulePath = @((Join-Path $PSScriptRoot "modules")),
  [string[]]$Modules = @(),
  [string[]]$ExcludeModules = @(),
  [switch]$ListModules,
  [switch]$Pretty,
  [switch]$ContinueOnModuleError = $true
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

$Nodes = @{}
$Edges = New-Object System.Collections.Generic.List[object]
$Findings = New-Object System.Collections.Generic.List[object]
$ModuleResults = New-Object System.Collections.Generic.List[object]

function New-HHNodeId {
  param([Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][string]$Key)
  return "${Type}:${Key}"
}

function New-HHNode {
  param(
    [Parameter(Mandatory)][string]$Type,
    [Parameter(Mandatory)][string]$Key,
    [string]$Label = $null,
    [hashtable]$Properties = @{}
  )
  return [ordered]@{
    id = (New-HHNodeId -Type $Type -Key $Key)
    type = $Type
    label = $(if ($Label) { $Label } else { $Key })
    properties = $Properties
  }
}

function New-HHEdge {
  param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Target,
    [Parameter(Mandatory)][string]$Type,
    [string]$Label = $null,
    [ValidateSet("critical","high","medium","low","info")][string]$Risk = "info",
    [string]$Evidence = "",
    [hashtable]$Properties = @{}
  )
  return [ordered]@{
    source = $Source
    target = $Target
    type = $Type
    label = $(if ($Label) { $Label } else { $Type })
    risk = $Risk
    evidence = $Evidence
    properties = $Properties
  }
}

function New-HHFinding {
  param(
    [ValidateSet("critical","high","medium","low","info")][string]$Severity,
    [Parameter(Mandatory)][string]$Title,
    [Parameter(Mandatory)][string]$Description,
    [string]$Evidence = "",
    [string]$Remediation = "Review the evidence and remove unnecessary privilege or write/control relationships.",
    [hashtable]$Properties = @{}
  )
  return [ordered]@{
    severity = $Severity
    title = $Title
    description = $Description
    evidence = $Evidence
    remediation = $Remediation
    properties = $Properties
  }
}

function Merge-HHModuleResult {
  param(
    [Parameter(Mandatory)]$Result,
    [Parameter(Mandatory)][string]$ModuleName
  )

  foreach ($node in @($Result.nodes)) {
    if (-not $node.id -and $node.type -and $node.key) {
      $node.id = New-HHNodeId -Type $node.type -Key $node.key
    }
    if (-not $node.id) { continue }
    if (-not $Nodes.ContainsKey($node.id)) {
      $Nodes[$node.id] = [ordered]@{
        id = $node.id
        type = $(if ($node.type) { $node.type } else { "Unknown" })
        label = $(if ($node.label) { $node.label } else { $node.id })
        properties = $(if ($node.properties) { $node.properties } else { @{} })
        sourceModules = @($ModuleName)
      }
    } else {
      $existing = $Nodes[$node.id]
      if ($node.properties) {
        foreach ($prop in $node.properties.PSObject.Properties) {
          $existing.properties[$prop.Name] = $prop.Value
        }
      }
      if ($existing.sourceModules -notcontains $ModuleName) {
        $existing.sourceModules = @($existing.sourceModules) + $ModuleName
      }
    }
  }

  foreach ($edge in @($Result.edges)) {
    if (-not $edge.source -or -not $edge.target -or -not $edge.type) { continue }
    $edgeObj = [ordered]@{
      source = $edge.source
      target = $edge.target
      type = $edge.type
      label = $(if ($edge.label) { $edge.label } else { $edge.type })
      risk = $(if ($edge.risk) { $edge.risk } else { "info" })
      evidence = $(if ($edge.evidence) { $edge.evidence } else { "" })
      properties = $(if ($edge.properties) { $edge.properties } else { @{} })
      sourceModule = $ModuleName
    }
    $Edges.Add($edgeObj) | Out-Null
  }

  foreach ($finding in @($Result.findings)) {
    if (-not $finding.title) { continue }
    $Findings.Add([ordered]@{
      severity = $(if ($finding.severity) { $finding.severity } else { "info" })
      title = $finding.title
      description = $(if ($finding.description) { $finding.description } else { "" })
      evidence = $(if ($finding.evidence) { $finding.evidence } else { "" })
      remediation = $(if ($finding.remediation) { $finding.remediation } else { "Review and remediate according to least privilege." })
      properties = $(if ($finding.properties) { $finding.properties } else { @{} })
      sourceModule = $ModuleName
    }) | Out-Null
  }
}

function Get-HHModuleFiles {
  $files = @()
  foreach ($rawPath in @($ModulePath)) {
    if ([string]::IsNullOrWhiteSpace($rawPath)) { continue }

    $resolvedPaths = @()
    try {
      $resolvedPaths = @(Resolve-Path -LiteralPath $rawPath -ErrorAction Stop | ForEach-Object { $_.Path })
    } catch {
      Write-Warning "Module path not found: $rawPath"
      continue
    }

    foreach ($path in $resolvedPaths) {
      $children = @()
      try {
        $children = @(Get-ChildItem -LiteralPath $path -Filter "*.ps1" -File -ErrorAction Stop | Sort-Object Name)
      } catch {
        # Windows PowerShell 2/3 compatibility: -File may not exist.
        $children = @(Get-ChildItem -LiteralPath $path -Filter "*.ps1" -ErrorAction Stop | Where-Object { -not $_.PSIsContainer } | Sort-Object Name)
      }

      foreach ($child in $children) {
        $name = [System.IO.Path]::GetFileNameWithoutExtension($child.Name)
        if ($Modules.Count -gt 0 -and $Modules -notcontains $name) { continue }
        if ($ExcludeModules -contains $name) { continue }
        $files += [ordered]@{ name = $name; path = $child.FullName }
      }
    }
  }
  return $files
}

$context = [ordered]@{
  Hostname = $env:COMPUTERNAME
  Domain = $env:USERDOMAIN
  CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  CollectionId = [guid]::NewGuid().ToString()
  Helpers = [ordered]@{
    NewNode = ${function:New-HHNode}
    NewEdge = ${function:New-HHEdge}
    NewFinding = ${function:New-HHFinding}
    NewNodeId = ${function:New-HHNodeId}
  }
}

$moduleFiles = @(Get-HHModuleFiles)
if ($ListModules) {
  if ($moduleFiles.Count -eq 0) {
    Write-Warning "No HostHound collector modules found. Checked ModulePath: $($ModulePath -join ', ')"
  } else {
    $moduleFiles | ConvertTo-Json -Depth 4
  }
  return
}

if ($moduleFiles.Count -eq 0) {
  Write-Warning "No HostHound collector modules found. Checked ModulePath: $($ModulePath -join ', ')"
}

foreach ($module in $moduleFiles) {
  $started = Get-Date
  $status = "ok"
  $errorText = $null
  try {
    Remove-Item Function:\Invoke-HostHoundModule -ErrorAction SilentlyContinue
    . $module.path
    if (-not (Get-Command Invoke-HostHoundModule -ErrorAction SilentlyContinue)) {
      throw "Module does not define Invoke-HostHoundModule."
    }
    $result = Invoke-HostHoundModule -Context $context
    if ($result) {
      Merge-HHModuleResult -Result $result -ModuleName $module.name
    }
  } catch {
    $status = "error"
    $errorText = $_.Exception.Message
    $Findings.Add((New-HHFinding -Severity "low" -Title "Module failed: $($module.name)" -Description "Collector module failed or returned invalid data." -Evidence $errorText -Remediation "Review module code and run with sufficient permissions.")) | Out-Null
    if (-not $ContinueOnModuleError) { throw }
  }
  $ModuleResults.Add([ordered]@{
    name = $module.name
    path = $module.path
    status = $status
    error = $errorText
    durationMs = [int]((Get-Date) - $started).TotalMilliseconds
  }) | Out-Null
}

# Build the final aggregate collection explicitly. Do not reuse the per-module $result
# variable here; older builds accidentally serialized the last module result.
$nodeArray = @()
foreach ($entry in $Nodes.GetEnumerator()) { $nodeArray += $entry.Value }

$edgeArray = @()
foreach ($edge in $Edges) { $edgeArray += $edge }

$findingArray = @()
foreach ($finding in $Findings) { $findingArray += $finding }

$moduleArray = @()
foreach ($moduleResult in $ModuleResults) { $moduleArray += $moduleResult }

$collection = [ordered]@{
  schema = "hosthound.collection.v1"
  platform = "windows"
  collectedAt = (Get-Date).ToUniversalTime().ToString("o")
  host = [ordered]@{
    name = $env:COMPUTERNAME
    user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    domain = $env:USERDOMAIN
  }
  collector = [ordered]@{
    name = "HostHound PowerShell Collector"
    version = "0.2.2"
    modulePaths = @($ModulePath)
    modules = $moduleArray
  }
  nodes = $nodeArray
  edges = $edgeArray
  findings = $findingArray
}

$jsonDepth = 20
if ($Pretty) {
  $json = $collection | ConvertTo-Json -Depth $jsonDepth
} else {
  $json = $collection | ConvertTo-Json -Depth $jsonDepth -Compress
}

$resolvedOutFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($resolvedOutFile, $json, $utf8NoBom)

# Validate that the file written is the aggregate collection, not a module object.
try {
  $written = Get-Content -LiteralPath $resolvedOutFile -Raw | ConvertFrom-Json
  if ($written.schema -ne "hosthound.collection.v1") {
    Write-Warning "Output validation failed: JSON root schema is '$($written.schema)'. The file is not a HostHound aggregate collection."
  }
  if (@($written.nodes).Count -ne $Nodes.Count) {
    Write-Warning "Output validation mismatch: in-memory nodes=$($Nodes.Count), written nodes=$(@($written.nodes).Count)."
  }
} catch {
  Write-Warning "Output validation failed: $($_.Exception.Message)"
}

Write-Host "HostHound collection written to $OutFile"
Write-Host "Modules: $($ModuleResults.Count) Nodes: $($Nodes.Count) Edges: $($Edges.Count) Findings: $($Findings.Count)"
