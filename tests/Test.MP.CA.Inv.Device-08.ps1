function Test-MpCAInvDevice08 {
    [MaesterTest(Id='MP.CA.Inv.Device-08',Title='BYOD enrollment restriction',Product='intune',Feature='device-enrollment',Area='devices',ResourceType='Policy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/intune/device-enrollment/create-platform-restrictions',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $configs = @(Read-CAInvGraph 'deviceManagement/deviceEnrollmentConfigurations' |
            Where-Object { (Get-CAInvProperty $_ '@odata.type' '') -match 'PlatformRestriction' })
        $keys = @('iosRestriction', 'androidRestriction', 'androidForWorkRestriction', 'windowsRestriction', 'macOSRestriction')
        $blocked = @(foreach ($config in $configs) {
            foreach ($key in $keys) {
                if (Get-CAInvProperty $config "$key.personalDeviceEnrollmentBlocked" $false) {
                    $key -replace 'Restriction$', ''
                }
            }
            # Single-platform restrictions expose one platformRestriction plus platformType instead of the per-platform blocks.
            if ((Get-CAInvProperty $config 'platformRestriction.personalDeviceEnrollmentBlocked' $false) -eq $true) {
                [string](Get-CAInvProperty $config 'platformType' 'unknown platform')
            }
        })
        $blocked = @($blocked | Sort-Object -Unique)
        if ($blocked.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No personal-device enrollment block was observed; deliberately assess BYOD risk.'
        }
        Complete-CAInvTest -Passed $true -Summary "At least one restriction blocks personal enrollment for: $($blocked -join ', '). Full platform and target coverage is not established."
    }
    catch { Complete-CAInvTest -Investigate -Summary "BYOD enrollment restrictions could not be assessed: $($_.Exception.Message)" }
}
