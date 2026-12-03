#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $MaesterManifest
)

$ErrorActionPreference = 'Stop'
Import-Module -Name $MaesterManifest -Force
Import-Module (Join-Path $PSScriptRoot '../CAInventory/CAInventory.psd1') -Force

$tenantId = '22222222-2222-2222-2222-222222222222'
$runId = '11111111-1111-1111-1111-111111111111'
$collectedAt = '2026-01-01T00:00:00+00:00'
$module = Get-Module CAInventory
$checks = @(& $module {
    $catalog = @((Get-CAInvConfig).CheckIds.checks)
    $definitions = Get-CAInvMaesterDefinition -Catalog $catalog
    foreach ($entry in $catalog) {
        [pscustomobject]@{
            CheckId = $entry.checkId
            Title = $entry.title
            Layer = $entry.layer
            DefaultSeverity = $entry.defaultSeverity
            Semantics = $definitions[$entry.checkId].Semantics
            ReadyMeaning = $definitions[$entry.checkId].ReadyMeaning
            Coverage = 'RecordsPresent'
            RecordCount = 1
        }
    }
})
$records = @(foreach ($check in $checks) {
    [pscustomobject]@{
        CheckId = $check.CheckId
        Status = 'Ready'
        TenantId = $tenantId
        CollectedAt = $collectedAt
        ObservedValue = 'Synthetic fixture; no tenant was queried.'
        NotAssessedReason = ''
    }
})
($records | Where-Object CheckId -EQ Device-05).Status = 'Gap'
($records | Where-Object CheckId -EQ Auth-13).Status = 'Review required'
($records | Where-Object CheckId -EQ Evidence-08).Status = 'Not assessed'
($records | Where-Object CheckId -EQ Evidence-08).NotAssessedReason = 'Synthetic read failure.'
$manifest = Import-PowerShellDataFile (Join-Path $PSScriptRoot '../CAInventory/CAInventory.psd1')
$assessment = [pscustomobject]@{
    SchemaVersion = 1
    MaesterMappingVersion = 1
    ModuleVersion = [string]$manifest.ModuleVersion
    ConfigHash = '0' * 64
    RunId = $runId
    TenantId = $tenantId
    CollectedAt = $collectedAt
    RunCompleted = $true
    LayersRun = @('0', '1', '2', '3', '4', '5', '6', '7')
    Checks = $checks
    Records = $records
    GoLive = [pscustomobject]@{ Ready = $false; Reasons = @('Synthetic gate, not recalculated by the adapter.') }
}
$path = Join-Path ([IO.Path]::GetTempPath()) ("cainventory-maester-validation-{0}.json" -f [guid]::NewGuid())
try {
    $assessment | ConvertTo-Json -Depth 50 | Set-Content -LiteralPath $path -Encoding utf8
    $config = @{
        GlobalSettings = @{
            'CAInventory.AssessmentPath' = $path
            'CAInventory.TenantId' = $tenantId
        }
    }
    $testPath = Join-Path $PSScriptRoot '../examples/maester/Test.CAI.1001.ps1'
    $rows = @(Invoke-MtTest -Path $testPath -Config $config)
    if ($rows.Count -ne $checks.Count) { throw "Expected $($checks.Count) Maester rows, got $($rows.Count)." }
    $expected = @{
        'CAI.1001.Foundation-02' = 'Passed'
        'CAI.1001.Device-05' = 'Failed'
        'CAI.1001.Auth-13' = 'Investigate'
        'CAI.1001.Evidence-08' = 'Skipped'
        'CAI.1001.Govern-02' = 'Investigate'
    }
    foreach ($id in $expected.Keys) {
        $row = @($rows | Where-Object Id -EQ $id)
        if ($row.Count -ne 1 -or $row[0].Result -ne $expected[$id]) {
            throw "Unexpected Maester result for $id; expected $($expected[$id])."
        }
    }
    if (@($rows | Where-Object Result -EQ Error).Count -gt 0) { throw 'Maester produced Error rows.' }
    if (($rows | Where-Object Id -EQ 'CAI.1001.Device-05').Severity -ne 'High') {
        throw 'Maester did not preserve the instance severity.'
    }
    $single = @(Invoke-MtTest -Path $testPath -Id 'CAI.1001.Device-05' -Config $config)
    if (@($single | Where-Object Result -NE NotRun).Count -ne 1 -or
        ($single | Where-Object Id -EQ 'CAI.1001.Device-05').Result -ne 'Failed') {
        throw 'Single-instance selection did not preserve the expected result.'
    }
    Write-Output "Validated $($rows.Count) Maester instances, status mapping, severity and single-instance selection."
}
finally {
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -ErrorAction Stop }
}
