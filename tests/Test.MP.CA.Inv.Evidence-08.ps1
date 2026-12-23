function Test-MpCAInvEvidence08 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-08',Title='Risk detections',Product='entra',Feature='identity-protection',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 was not detected, so risk detections are not available.' -Evidence $licenses -Fix (Get-CAInvLicenseFix -License 'Entra ID P2') }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $since = [datetimeoffset]::UtcNow.AddDays(-$days).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $detections = @(Read-CAInvGraph "identityProtection/riskDetections?`$filter=detectedDateTime ge $since")
        if ($detections.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "No risk detections in the last $days days." -Evidence $licenses -Fix 'Nothing to fix: this check only lists.'
        }
        $rows = @($detections | Group-Object { [string](Get-CAInvProperty $_ 'riskEventType' '') } | Sort-Object Count -Descending | ForEach-Object {
            [pscustomobject]@{
                'Detection type' = $_.Name
                Detections       = $_.Count
                Users            = @($_.Group | ForEach-Object { [string](Get-CAInvProperty $_ 'userPrincipalName' '') } | Where-Object { $_ } | Select-Object -Unique).Count
            }
        })
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$(Format-CAInvCount $detections.Count 'risk detection') in the last $days days." -Table $rows -Evidence $detections -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Evidence-07` shows the users with open risk, `MP.CA.Inv.Evidence-09` whether policies act on risk.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risk detections could not be read: $($_.Exception.Message)" -Fix (Get-CAInvEmergencyCatchFix -Message $_.Exception.Message -Permission 'Organization.Read.All', 'IdentityRiskEvent.Read.All') }
}
