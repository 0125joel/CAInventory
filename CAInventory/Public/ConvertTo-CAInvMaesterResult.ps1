function ConvertTo-CAInvMaesterResult {
    <#
    .SYNOPSIS
        Converts catalog checks from an assessment into Maester family instances.
    .DESCRIPTION
        Pure conversion: no connection, collection, or recomputation of the go-live gate.
        Every catalog check has explicit inventory, readiness, manual-review or integrity semantics.
        All source records remain available in Data. No benchmark criteria are substituted.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [object] $Assessment,

        [Parameter(Mandatory)]
        [string] $TenantId,

        [string[]] $CheckId = @()
    )

    if ((Get-CAInvProp $Assessment 'SchemaVersion') -ne 1) { throw 'Unsupported assessment schema version.' }
    if ((Get-CAInvProp $Assessment 'MaesterMappingVersion') -ne 1) { throw 'Unsupported Maester mapping version.' }
    if ((Get-CAInvProp $Assessment 'RunCompleted') -isnot [bool] -or -not $Assessment.RunCompleted) {
        throw 'The assessment run did not complete.'
    }
    foreach ($name in @('RunId', 'TenantId', 'CollectedAt', 'ModuleVersion', 'ConfigHash')) {
        if ([string]::IsNullOrWhiteSpace([string](Get-CAInvProp $Assessment $name))) {
            throw "Assessment is missing $name."
        }
    }
    $runGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$Assessment.RunId, [ref]$runGuid)) { throw 'Assessment RunId is not a GUID.' }
    if ($Assessment.TenantId -ne $TenantId) { throw 'Assessment tenant does not match the requested tenant.' }
    $collectedAt = [datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse([string]$Assessment.CollectedAt, [cultureinfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None, [ref]$collectedAt)) {
        throw 'Assessment CollectedAt is not a valid timestamp.'
    }
    $manifest = Import-PowerShellDataFile (Join-Path $script:ModuleRoot 'CAInventory.psd1')
    if ($Assessment.ModuleVersion -ne [string]$manifest.ModuleVersion) {
        throw 'Assessment module version does not match the converter; use the producing version.'
    }
    foreach ($name in @('Checks', 'Records', 'GoLive', 'LayersRun')) {
        if ($Assessment -is [System.Collections.IDictionary]) {
            if (-not $Assessment.Contains($name) -or $null -eq $Assessment[$name]) {
                throw "Assessment is missing $name."
            }
        }
        else {
            $property = $Assessment.PSObject.Properties[$name]
            if (-not $property -or $null -eq $property.Value) { throw "Assessment is missing $name." }
        }
    }

    $checks = @{}
    foreach ($check in @($Assessment.Checks)) {
        $id = [string](Get-CAInvProp $check 'CheckId')
        if (-not $id -or $checks.ContainsKey($id)) { throw "Invalid or duplicate assessment CheckId '$id'." }
        $checks[$id] = $check
    }
    $catalog = @((Get-CAInvConfig).CheckIds.checks)
    $definitions = Get-CAInvMaesterDefinition -Catalog $catalog
    if ($CheckId.Count -eq 0) { $CheckId = @($catalog | ForEach-Object { $_.checkId }) }
    $records = @($Assessment.Records)
    foreach ($record in $records) {
        $id = [string](Get-CAInvProp $record 'CheckId')
        if (-not $checks.ContainsKey($id)) { throw "Unknown record CheckId '$id'." }
        if ((Get-CAInvProp $record 'TenantId') -ne $TenantId -or
            (Get-CAInvProp $record 'CollectedAt') -ne $Assessment.CollectedAt) {
            throw "Record $id does not belong to this assessment."
        }
        if ((Get-CAInvProp $record 'Status') -notin @('Ready', 'Gap', 'Review required', 'Not assessed')) {
            throw "Unknown status for $id."
        }
        if ($record.Status -eq 'Not assessed' -and
            [string]::IsNullOrWhiteSpace([string](Get-CAInvProp $record 'NotAssessedReason'))) {
            throw "Not assessed record $id has no reason."
        }
    }

    foreach ($id in @($CheckId | Select-Object -Unique)) {
        if (-not $checks.ContainsKey($id)) { throw "Assessment catalog is missing $id." }
        $check = $checks[$id]
        $definition = @($catalog | Where-Object checkId -EQ $id) | Select-Object -First 1
        if (-not $definition -or $check.DefaultSeverity -ne $definition.defaultSeverity -or
            $check.Layer -ne $definition.layer -or $check.Title -ne $definition.title) {
            throw "Assessment catalog definition does not match the converter for $id."
        }
        if ($check.Semantics -ne $definitions[$id].Semantics -or
            $check.ReadyMeaning -ne $definitions[$id].ReadyMeaning) {
            throw "Assessment semantics do not match the converter for $id."
        }
        $source = @($records | Where-Object { $_.CheckId -eq $id })
        if ($source.Count -ne $check.RecordCount) { throw "Record count mismatch for $id." }
        if ($check.Coverage -notin @('RecordsPresent', 'NoRecords', 'LayerNotSelected') -or
            (($source.Count -gt 0) -ne ($check.Coverage -eq 'RecordsPresent'))) {
            throw "Invalid coverage for $id."
        }
        if ($check.DefaultSeverity -notin @('High', 'Medium', 'Low', 'Info')) {
            throw "Invalid catalog severity for $id."
        }

        $semantics = [string]$check.Semantics
        $statuses = @($source | ForEach-Object { $_.Status } | Select-Object -Unique)
        $reasonCode = ''
        $reason = ''
        if ($source.Count -eq 0) {
            $result = 'Skipped'
            $reasonCode = [string]$check.Coverage
            $reason = if ($check.Coverage -eq 'LayerNotSelected') { 'The catalog layer was not selected.' }
            else { 'No record was produced; absence is not a successful assessment.' }
        }
        elseif ('Gap' -in $statuses) {
            $result = 'Failed'
            $reason = 'At least one source record is a Gap.'
        }
        elseif ('Review required' -in $statuses) {
            $result = 'Investigate'
            $reason = 'At least one source record requires review.'
        }
        elseif ('Not assessed' -in $statuses) {
            $result = 'Skipped'
            $reasonCode = 'NotAssessed'
            $reason = (@($source | Where-Object Status -EQ 'Not assessed' |
                    ForEach-Object { $_.NotAssessedReason }) -join '; ')
        }
        elseif ($semantics -eq 'ManualReview') {
            $result = 'Investigate'
            $reasonCode = 'ManualVerificationRequired'
            $reason = [string]$check.ReadyMeaning
        }
        else {
            $result = 'Passed'
            $reasonCode = if ($semantics -eq 'Inventory') { 'InventoryCollected' } else { 'CollectorReady' }
            $reason = [string]$check.ReadyMeaning
        }

        [pscustomobject]@{
            Id       = $id
            Title    = if ($semantics -eq 'Inventory') { "Inventory collected: $($check.Title)" }
            elseif ($semantics -eq 'ModuleIntegrity') { "Module integrity: $($check.Title)" }
            else { $check.Title }
            Severity = if ($semantics -eq 'Inventory') { 'Info' } else { $check.DefaultSeverity }
            Fields   = @{ Layer = [string]$check.Layer; Semantics = $semantics; CheckId = $id }
            Data     = [pscustomobject]@{
                Result         = $result
                ReasonCode     = $reasonCode
                Reason         = $reason
                SourceStatuses = $statuses
                HasUnassessedRecords = 'Not assessed' -in $statuses
                Records        = $source
                RunId          = $Assessment.RunId
                TenantId       = $Assessment.TenantId
            }
        }
    }
}
