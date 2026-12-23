<#
.SYNOPSIS
  Collect a read-only host snapshot for byovd-guard (schema byovdguard.snapshot/1).

.DESCRIPTION
  Enumerates kernel drivers (registry ImagePath + Win32_SystemDriver state),
  optionally hashes files in temp/public directories (-Hash), and optionally
  reads service-install (System 7045) and Sysmon driver-load (event 6) events
  (-Events).  device_opens is left empty: that section is fed from ETW / audit
  data produced outside this script.

.PARAMETER OutFile
  Output JSON path (default: byovd-snapshot.json in the current directory).

.PARAMETER Hash
  Hash files in C:\Windows\Temp, the current user's temp dirs and
  C:\Users\Public (top level only, files up to -MaxFileMB).

.PARAMETER Events
  Read the last 200 System 7045 and Sysmon 6 events (skipped if unavailable).

.PARAMETER MaxFileMB
  Skip files larger than this size when hashing (default: 64).
#>
[CmdletBinding()]
param(
  [string]$OutFile = 'byovd-snapshot.json',
  [switch]$Hash,
  [switch]$Events,
  [int]$MaxFileMB = 64
)

$ErrorActionPreference = 'Continue'

function Get-EventDataMap {
  param([object]$EventRecord)
  $map = @{}
  try {
    [xml]$xml = $EventRecord.ToXml()
    $datas = @($xml.Event.EventData.Data)
    $named = $false
    foreach ($d in $datas) {
      $name = [string]$d.Name
      if ($name) { $named = $true; $map[$name] = [string]$d.'#text' }
    }
    if (-not $named) {
      for ($i = 0; $i -lt $datas.Count; $i++) { $map[[string]$i] = [string]$datas[$i].'#text' }
    }
  } catch { }
  return $map
}

# ---- drivers -----------------------------------------------------------------
$driverInfo = @{}
try {
  foreach ($d in (Get-CimInstance Win32_SystemDriver -ErrorAction Stop)) {
    $driverInfo[[string]$d.Name] = @{
      state        = [string]$d.State
      start_mode   = [string]$d.StartMode
      display_name = [string]$d.DisplayName
      path_name    = [string]$d.PathName
      service_type = [string]$d.ServiceType
    }
  }
} catch { }

$startModeNames = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
$drivers = New-Object System.Collections.Generic.List[object]

foreach ($svcKey in (Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue)) {
  try {
    $props = Get-ItemProperty -Path $svcKey.PSPath -ErrorAction Stop
    $type = 0
    if ($null -ne $props.Type) { [void][int]::TryParse([string]$props.Type, [ref]$type) }
    # kernel driver (1) or file system driver (2); skip user-mode services
    if (($type -band 3) -eq 0) { continue }
    $name = ($svcKey.Name -split '\\')[-1]
    $image = [string]$props.ImagePath
    if (-not $image) {
      $info = $driverInfo[$name]
      if ($info) { $image = [string]$info.path_name }
    }
    if (-not $image) { continue }

    $state = ''
    $startMode = ''
    $displayName = [string]$props.DisplayName
    $svcType = 'Kernel Driver'
    $info = $driverInfo[$name]
    if ($info) {
      $state = [string]$info.state
      $startMode = [string]$info.start_mode
      if (-not $displayName) { $displayName = [string]$info.display_name }
      if ($info.service_type) { $svcType = [string]$info.service_type }
    }
    if (-not $startMode -and $null -ne $props.Start) {
      $startNum = 0
      if ([int]::TryParse([string]$props.Start, [ref]$startNum)) {
        $startMode = [string]$startModeNames[$startNum]
      }
    }
    $drivers.Add([pscustomobject]@{
      name         = $name
      display_name = $displayName
      state        = $state
      start_mode   = $startMode
      image_path   = $image
      service_type = $svcType
    })
  } catch { }
}

# ---- files (optional, hashed) ------------------------------------------------
$files = New-Object System.Collections.Generic.List[object]

if ($Hash) {
  $dirs = @()
  foreach ($d in @(
      (Join-Path $env:WINDIR 'Temp'),
      $env:TEMP,
      (Join-Path $env:USERPROFILE 'AppData\Local\Temp'),
      'C:\Users\Public'
    )) {
    if ($d -and (Test-Path -LiteralPath $d -PathType Container) -and ($dirs -notcontains $d)) { $dirs += $d }
  }
  $limit = [int64]$MaxFileMB * 1MB
  foreach ($dir in $dirs) {
    foreach ($f in (Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue)) {
      try {
        if ($f.Length -gt $limit) { continue }
        $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        $files.Add([pscustomobject]@{
          path   = [string]$f.FullName
          sha256 = $h
          size   = [int64]$f.Length
        })
      } catch { }
    }
  }
}

# ---- events (optional) -------------------------------------------------------
$eventsOut = New-Object System.Collections.Generic.List[object]

if ($Events) {
  try {
    foreach ($ev in (Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045 } -MaxEvents 200 -ErrorAction Stop)) {
      $raw = Get-EventDataMap -EventRecord $ev
      $svcName = if ($raw['ServiceName']) { $raw['ServiceName'] } else { $raw['0'] }
      $svcImage = if ($raw['ImagePath']) { $raw['ImagePath'] } elseif ($raw['ServiceFileName']) { $raw['ServiceFileName'] } else { $raw['1'] }
      $eventsOut.Add([pscustomobject]@{
        channel    = 'System'
        event_id   = 7045
        time       = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        event_data = [pscustomobject]@{
          ServiceName     = [string]$svcName
          ServiceFileName = [string]$svcImage
          ServiceType     = [string]$raw['ServiceType']
          StartType       = [string]$raw['StartType']
          AccountName     = [string]$raw['AccountName']
        }
      })
    }
  } catch { }

  try {
    foreach ($ev in (Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 6 } -MaxEvents 200 -ErrorAction Stop)) {
      $raw = Get-EventDataMap -EventRecord $ev
      $eventsOut.Add([pscustomobject]@{
        channel    = 'Microsoft-Windows-Sysmon/Operational'
        event_id   = 6
        time       = $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        event_data = [pscustomobject]@{
          ImageLoaded = [string]$raw['ImageLoaded']
          Hashes      = [string]$raw['Hashes']
          Signed      = [string]$raw['Signed']
          Signature   = [string]$raw['Signature']
          SignatureStatus = [string]$raw['SignatureStatus']
        }
      })
    }
  } catch { }
}

# ---- output ------------------------------------------------------------------
# Windows PowerShell 5.1 trips over @($genericList) inside a [pscustomobject]
# literal ("Argument types do not match"), so materialise plain arrays first.
$driversArr = $drivers.ToArray()
$filesArr = $files.ToArray()
$eventsArr = $eventsOut.ToArray()
$snapshot = [pscustomobject]@{
  schema        = 'byovdguard.snapshot/1'
  host          = $env:COMPUTERNAME
  collected_at  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  drivers       = $driversArr
  files         = $filesArr
  device_opens  = @()
  events        = $eventsArr
}

$fullOut = $OutFile
if (-not [System.IO.Path]::IsPathRooted($fullOut)) {
  $fullOut = Join-Path (Get-Location).Path $fullOut
}
$json = $snapshot | ConvertTo-Json -Depth 6
$utf8 = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($fullOut, $json, $utf8)
Write-Output ("wrote {0}: drivers={1} files={2} events={3}" -f $fullOut, $drivers.Count, $files.Count, $eventsOut.Count)
