function Test-MpCAInvDevice06 {
    [MaesterTest(Id='MP.CA.Inv.Device-06',Title='Validity period of the compliance status',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Tenant',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/compliance/overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) {
            return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected; this compliance setting cannot be assessed.'
        }
        $settings = @(Read-CAInvGraph 'deviceManagement/settings' -ApiVersion beta)
        if ($settings.Count -ne 1) { throw 'Device management did not return exactly one settings object.' }
        $value = Get-CAInvProperty $settings[0] 'deviceComplianceCheckinThresholdDays'
        if ($null -eq $value) { return Complete-CAInvTest -Skipped -Summary 'The compliance check-in threshold was not returned.' }
        $days = [int]::Parse([string]$value)
        if ($days -gt 30) {
            return Complete-CAInvTest -Investigate -Summary "Compliance remains valid for $days days; review the extended period."
        }
        Complete-CAInvTest -Passed $true -Summary "Compliance remains valid for $days days. This check uses CAInventory's 30-day criterion, not a 7-day benchmark."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Compliance validity could not be assessed: $($_.Exception.Message)" }
}
