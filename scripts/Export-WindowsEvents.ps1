<#
.SYNOPSIS
    Exports Windows events with all their fields for soc-agent. Read-only.
.EXAMPLE
    .\Export-WindowsEvents.ps1 -Hours 24 -Output events.ndjson
.EXAMPLE
    .\Export-WindowsEvents.ps1 -Path .\Security.evtx -Output events.ndjson
#>
param(
    [string]$Path,
    [int]$Hours = 24,
    [int]$MaxEvents = 50000,
    [string]$Output = "events.ndjson"
)

$ids = @{
    "Security" = 1102, 4624, 4625, 4648, 4662, 4688, 4697, 4698, 4702, 4719, 4720, 4726, 4728, 4732, 4740, 4756, 4769
    "System" = 104, 7045
    "Microsoft-Windows-Sysmon/Operational" = 1, 3, 6, 8, 10, 13, 19, 20, 21, 22, 25
    "Microsoft-Windows-PowerShell/Operational" = , 4104
    "Microsoft-Windows-Windows Defender/Operational" = 1116, 1117, 5001, 5010, 5012
}

function Convert-Event($record) {
    $fields = [ordered]@{
        EventID      = $record.Id
        Channel      = $record.LogName
        ProviderName = $record.ProviderName
        Computer     = $record.MachineName
        RecordID     = $record.RecordId
        TimeCreated  = $record.TimeCreated.ToUniversalTime().ToString("o")
    }
    $xml = [xml]$record.ToXml()
    foreach ($data in $xml.Event.EventData.Data) {
        if ($data.Name) { $fields[$data.Name] = $data.'#text' }
    }
    $fields | ConvertTo-Json -Compress
}

$found = if ($Path) {
    Get-WinEvent -Path $Path -MaxEvents $MaxEvents
} else {
    $since = (Get-Date).AddHours(-$Hours)
    foreach ($log in $ids.Keys) {
        # Sysmon and others are often not installed. Asking for a missing log is a
        # terminating error that -ErrorAction cannot silence.
        if (-not (Get-WinEvent -ListLog $log -ErrorAction SilentlyContinue)) {
            Write-Host "Skipping $log (not on this computer)"
            continue
        }
        try {
            Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids[$log]; StartTime = $since } `
                -MaxEvents $MaxEvents -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") {
                Write-Warning "Could not read ${log}: $($_.Exception.Message)"
            }
        }
    }
}

$count = 0
$found | ForEach-Object { $count++; Convert-Event $_ } | Set-Content -Path $Output -Encoding UTF8
Write-Host "$count event(s) written to $Output"
if ($count -eq 0) { Write-Warning "Nothing found. Run PowerShell as administrator to read the Security log." }
