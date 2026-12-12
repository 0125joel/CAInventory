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
            return Complete-CAInvTest -Investigate -Summary "The compliance status validity period is $days days, above the Microsoft default of 30. A device that stops checking in keeps counting as compliant for up to $days days." -Expected 'The compliance status validity period is at the Microsoft default of 30 days or less, or you have decided that the longer period is acceptable. No published norm sets a stricter value.'
        }
        Complete-CAInvTest -Passed $true -Summary "The compliance status validity period is $days days, at or below the Microsoft default of 30. A device that has not checked in within $days days is treated as not compliant."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Compliance validity could not be assessed: $($_.Exception.Message)" }
}
