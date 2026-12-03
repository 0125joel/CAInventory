function Get-CAInvMaesterDefinition {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)]
        [array] $Catalog
    )

    $path = Join-Path $script:ModuleRoot 'config/maester-checks.json'
    $mapping = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable
    if ($mapping.mappingVersion -ne 1) { throw 'Unsupported Maester mapping version.' }
    $known = @{}
    foreach ($entry in $Catalog) {
        if ($known.ContainsKey([string]$entry.checkId)) { throw "Duplicate catalog CheckId '$($entry.checkId)'." }
        $known[[string]$entry.checkId] = $entry
    }

    $definitions = @{}
    foreach ($kind in $mapping.groups.Keys) {
        if ($kind -notin @('Inventory', 'Readiness', 'ManualReview', 'ModuleIntegrity')) {
            throw "Unknown Maester semantics '$kind'."
        }
        foreach ($id in $mapping.groups[$kind]) {
            if (-not $known.ContainsKey($id)) { throw "Unknown mapped CheckId '$id'." }
            if ($definitions.ContainsKey($id)) { throw "Duplicate mapped CheckId '$id'." }
            $meaning = if ($mapping.readyDescriptions.ContainsKey($id)) { [string]$mapping.readyDescriptions[$id] }
            elseif ($kind -eq 'Inventory') { 'Inventory was collected; this is not a security judgment.' }
            elseif ($kind -eq 'ManualReview') { 'This check requires human verification, not an automatic pass.' }
            elseif ($kind -eq 'ModuleIntegrity') { 'Produced module-integrity findings are Ready, not a tenant security assessment.' }
            else { 'All produced records are Ready under this collector''s criteria; this does not establish benchmark equivalence or complete coverage.' }
            if ([string]::IsNullOrWhiteSpace($meaning)) { throw "Empty Ready description for $id." }
            $definitions[$id] = [pscustomobject]@{
                Semantics = $kind
                ReadyMeaning = $meaning
            }
        }
    }
    foreach ($id in $known.Keys) {
        if (-not $definitions.ContainsKey($id)) { throw "Missing Maester semantics for $id." }
    }
    foreach ($id in $mapping.readyDescriptions.Keys) {
        if (-not $definitions.ContainsKey($id)) { throw "Unknown Ready description CheckId '$id'." }
    }
    return $definitions
}
