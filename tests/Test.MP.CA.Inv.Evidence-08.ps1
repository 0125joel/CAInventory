function Test-MpCAInvEvidence08 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-08',Title='Risk detections',Product='entra',Feature='identity-protection',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Evidence',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 capability was not detected.' }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $since = [datetimeoffset]::UtcNow.AddDays(-$days).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $detections = @(Read-CAInvGraph "identityProtection/riskDetections?`$filter=detectedDateTime ge $since")
        if ($detections.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "No risk detections were found in the requested $days-day window; completeness is not proven."
        }
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($detections.Count) risk detections in the requested $days-day window; this is not a security verdict or retention guarantee." -Evidence $detections
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risk detections could not be inventoried: $($_.Exception.Message)" }
}
