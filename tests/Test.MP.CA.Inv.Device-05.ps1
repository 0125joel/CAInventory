function Test-MpCAInvDevice05 {
    [MaesterTest(Id='MP.CA.Inv.Device-05',Title='Default compliance action for unmanaged devices',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Tenant',Severity='High',UserImpact='High',ImplementationCost='Low',Mitre='None',Control=('cis-m365:4.1','nist-800-53-r5:CM-6'),Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/compliance/overview',Author='0125joel')]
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
        $secure = Get-CAInvProperty $settings[0] 'secureByDefault'
        if ($null -eq $secure -or $secure -isnot [bool]) {
            return Complete-CAInvTest -Skipped -Summary 'The secureByDefault setting is absent or not a boolean.' -Evidence $settings -Fix 'Nothing to fix yet: Graph did not return a usable value. Run the test again.'
        }
        $rows = @([pscustomobject]@{ Setting = 'Mark devices with no compliance policy assigned as'; Value = $(if ($secure) { 'Not compliant' } else { 'Compliant' }) })
        if ($secure) {
            return Complete-CAInvTest -Passed $true -Summary 'Devices without a compliance policy are treated as not compliant.' -Table $rows -Evidence $settings -Fix 'Nothing to fix.'
        }
        $fix = Format-CAInvFix -Goal 'count devices without a compliance policy as not compliant.' -Steps @(
            'Check first with `MP.CA.Inv.Device-02` that every platform in use has an assigned compliance policy.'
            'In the Microsoft Intune admin center, go to **Endpoint security** > **Device compliance** > **Compliance policy settings**.'
            'Change the setting in the table.'
        ) -Settings ([ordered]@{ 'Mark devices with no compliance policy assigned as' = 'Not compliant' }) -WatchOut 'A device without a compliance policy is blocked straight away where Conditional Access requires a compliant device.' -Link ([ordered]@{ 'Compliance policy settings' = 'https://learn.microsoft.com/en-us/intune/device-security/compliance/overview' })
        Complete-CAInvTest -Passed $false -Summary "Devices without a compliance policy are treated as compliant, so a 'require compliant device' grant lets them through." -Table $rows -Expected "The Intune setting 'Mark devices with no compliance policy assigned as' is set to Not compliant." -Evidence $settings -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Default compliance action could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
