function Test-MpCAInvDevice06 {
    [MaesterTest(Id='MP.CA.Inv.Device-06',Title='Validity period of the compliance status',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Tenant',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/compliance/overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Organization.Read.All', 'DeviceManagementServiceConfig.Read.All'
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) {
            return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected; this compliance setting cannot be assessed.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Intune Plan 1')
        }
        $settings = @(Read-CAInvGraph 'deviceManagement/settings' -ApiVersion beta)
        if ($settings.Count -ne 1) { throw 'Device management did not return exactly one settings object.' }
        $value = Get-CAInvProperty $settings[0] 'deviceComplianceCheckinThresholdDays'
        if ($null -eq $value) { return Complete-CAInvTest -Skipped -Summary 'The compliance check-in threshold was not returned.' -Evidence $settings -Fix 'Nothing to fix yet: Graph did not return the value. Run the test again.' }
        $days = [int]::Parse([string]$value)
        $rows = @([pscustomobject]@{ Setting = 'Compliance status validity period (days)'; Value = $days; 'Highest allowed' = 30 })
        if ($days -gt 30) {
            $fix = Format-CAInvFix -Goal 'set the compliance status validity period to 30 days or less.' -Steps @(
                'In the Microsoft Intune admin center, go to **Endpoint security** > **Device compliance** > **Compliance policy settings**.'
                'Change the setting in the table.'
            ) -Settings ([ordered]@{ 'Compliance status validity period (days)' = '30 or less' }) -WatchOut 'Devices that have been offline longer count as not compliant until they sync. Think of people on long leave and spare devices.' -Link ([ordered]@{ 'Compliance policy settings' = 'https://learn.microsoft.com/en-us/intune/device-security/compliance/overview' })
            return Complete-CAInvTest -Passed $false -Summary "The compliance status validity period is $days days, above the Microsoft default of 30. A device that stops checking in stays compliant for up to $days days." -Table $rows -Expected 'The compliance status validity period is 30 days, the Microsoft default, or less.' -Evidence $settings -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "The compliance status validity period is $days days, at or below the Microsoft default of 30. A device that has not checked in within $days days is treated as not compliant." -Table $rows -Evidence $settings -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Compliance validity could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
