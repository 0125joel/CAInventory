function Get-CAInvAssessmentInstance {
    [CmdletBinding()]
    param()

    $path = [string](Get-MtSetting -Name 'CAInventory.AssessmentPath' -Default '')
    if (-not $path) { throw 'Set CAInventory.AssessmentPath to an assessment.json from a completed run.' }
    $tenant = [string](Get-MtSetting -Name 'CAInventory.TenantId' -Default '')
    if (-not $tenant) { throw 'Set CAInventory.TenantId to the expected assessment tenant.' }
    $assessment = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 50
    ConvertTo-CAInvMaesterResult -Assessment $assessment -TenantId $tenant
}

function Test-CAInvAssessment {
    [MaesterTest(
        Id = 'CAI.1001',
        Title = 'CAInventory assessment results',
        Severity = 'Info',
        Service = 'None',
        InstanceSource = 'Get-CAInvAssessmentInstance'
    )]
    [CmdletBinding()]
    [OutputType([bool])]
    param($Instance)

    $data = $Instance.Data
    $counts = @($data.Records | Group-Object Status | ForEach-Object { "$($_.Name): $($_.Count)" }) -join '; '
    $detail = "$($data.Reason)`n`nRun: $($data.RunId). Source records: $counts"
    if ($data.HasUnassessedRecords) {
        $detail += "`n`nThis result includes unassessed source records; it is not a complete assessment."
    }
    if ($data.Records.Count -gt 0) {
        $json = $data.Records | ConvertTo-Json -Depth 20 -AsArray
        $json = $json.Replace([string][char]96, '\u0060')
        $detail += "`n`nSource findings:`n`n" + '```json' + "`n$json`n" + '```'
    }
    switch ($data.Result) {
        'Passed' { Add-MtTestResultDetail -Result $detail; return $true }
        'Failed' { Add-MtTestResultDetail -Result $detail; return $false }
        'Investigate' { Add-MtTestResultDetail -Result $detail -Investigate; return $null }
        'Skipped' {
            Add-MtTestResultDetail -Result $detail -SkippedBecause Custom -SkippedCustomReason $data.Reason
            return $null
        }
        default { throw "Unknown converted result '$($data.Result)'." }
    }
}
