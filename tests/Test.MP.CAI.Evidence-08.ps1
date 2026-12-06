function Test-MpCaiEvidence08 {
    [MaesterTest(Id='MP.CAI.Evidence-08',Title='Risk detections',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $licenses = Get-CaiLicense
        if (-not $licenses.EntraIdP2) { return Complete-CaiTest -Skipped -Summary 'Entra ID P2 capability was not detected.' }
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        if ($days -lt 1 -or $days -gt 90) { throw 'CAInventory.LookbackDays must be between 1 and 90.' }
        $since = [datetimeoffset]::UtcNow.AddDays(-$days).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $detections = @(Read-CaiGraph "identityProtection/riskDetections?`$filter=detectedDateTime ge $since")
        if ($detections.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary "No risk detections were returned in the requested $days-day window; completeness was not proven."
        }
        Complete-CaiTest -Passed $true -Summary "Inventoried $($detections.Count) risk detections in the requested $days-day window; this is not a security verdict or retention guarantee." -Evidence $detections
    }
    catch { Complete-CaiTest -Investigate -Summary "Risk detections could not be inventoried: $($_.Exception.Message)" }
}
