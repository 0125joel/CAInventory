function Test-MpCAInvDevice05 {
    [MaesterTest(Id='MP.CA.Inv.Device-05',Title='Default compliance action for unmanaged devices',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Tenant',Severity='High',UserImpact='High',ImplementationCost='Low',Mitre='None',Control=('cis-m365:4.1','nist-800-53-r5:CM-6'),Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/compliance/overview',Author='0125joel')]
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
        $secure = Get-CAInvProperty $settings[0] 'secureByDefault'
        if ($null -eq $secure -or $secure -isnot [bool]) {
            return Complete-CAInvTest -Skipped -Summary 'The secureByDefault setting is absent or not a boolean.'
        }
        Complete-CAInvTest -Passed $secure -Summary "Mark devices without a compliance policy as not compliant: $secure."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Default compliance action could not be assessed: $($_.Exception.Message)" }
}
