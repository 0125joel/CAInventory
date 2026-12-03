function New-CAInvAssessmentResult {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $ctx = $script:CAInvContext
    if (-not $ctx) { throw 'An assessment requires a run context.' }
    foreach ($name in @('RunId', 'TenantId', 'CollectedAt', 'LayersRun', 'Config', 'Records')) {
        $property = $ctx.PSObject.Properties[$name]
        if (-not $property -or $null -eq $property.Value) { throw "Assessment context is missing $name." }
    }

    $catalog = @(Get-CAInvProp $ctx 'Config.CheckIds.checks' @())
    if ($catalog.Count -eq 0) { throw 'An assessment requires a non-empty check catalog.' }
    $definitions = Get-CAInvMaesterDefinition -Catalog $catalog
    $known = @{}
    foreach ($entry in $catalog) {
        $id = [string]$entry.checkId
        if (-not $id -or $known.ContainsKey($id)) { throw "Invalid or duplicate catalog CheckId '$id'." }
        $known[$id] = $entry
    }

    $records = @($ctx.Records.ToArray())
    $counts = @{}
    foreach ($record in $records) {
        if (-not $known.ContainsKey([string]$record.CheckId)) { throw "Unknown record CheckId '$($record.CheckId)'." }
        if ($record.Status -notin @('Ready', 'Gap', 'Review required', 'Not assessed')) {
            throw "Unknown status '$($record.Status)' for $($record.CheckId)."
        }
        if ($record.TenantId -ne $ctx.TenantId -or $record.CollectedAt -ne $ctx.CollectedAt) {
            throw "Record $($record.CheckId) does not belong to this assessment."
        }
        if (-not $counts.ContainsKey($record.CheckId)) { $counts[$record.CheckId] = 0 }
        $counts[$record.CheckId]++
    }

    $configJson = @{ Collector = $ctx.Config; Maester = $definitions } | ConvertTo-Json -Depth 50 -Compress
    $configHash = [Convert]::ToHexString(
        [System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($configJson))).ToLowerInvariant()
    $manifest = Import-PowerShellDataFile (Join-Path $script:ModuleRoot 'CAInventory.psd1')
    $checks = @(foreach ($entry in $catalog) {
        $count = if ($counts.ContainsKey($entry.checkId)) { $counts[$entry.checkId] } else { 0 }
        $selected = [string]$entry.layer -in [string[]]$ctx.LayersRun
        # Some producers run outside their catalog layer; presence always wins over selection.
        $coverage = if ($count -gt 0) { 'RecordsPresent' }
        elseif ($selected) { 'NoRecords' }
        else { 'LayerNotSelected' }
        [pscustomobject]@{
            CheckId         = [string]$entry.checkId
            Title           = [string]$entry.title
            Layer           = [int]$entry.layer
            DefaultSeverity = [string]$entry.defaultSeverity
            Semantics       = $definitions[$entry.checkId].Semantics
            ReadyMeaning    = $definitions[$entry.checkId].ReadyMeaning
            Coverage        = $coverage
            RecordCount     = $count
        }
    })

    [pscustomobject]@{
        SchemaVersion         = 1
        ModuleVersion         = [string]$manifest.ModuleVersion
        MaesterMappingVersion = 1
        ConfigHash            = $configHash
        RunId                 = [string]$ctx.RunId
        TenantId              = [string]$ctx.TenantId
        CollectedAt           = [string]$ctx.CollectedAt
        RunCompleted          = $true
        LayersRun             = [string[]]$ctx.LayersRun
        EffectiveLookbackDays = [int]$ctx.EffectiveLookbackDays
        Checks                = $checks
        Records               = $records
        GoLive                = Get-CAInvGoLiveStatus -Records $records
    }
}
