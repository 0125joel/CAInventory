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
        $platformNames = @{ ios = 'iOS'; android = 'Android'; androidForWork = 'Android Enterprise'; androidWork = 'Android Enterprise'; windows = 'Windows'; macOS = 'macOS' }
        $blocked = @($blocked | ForEach-Object { if ($platformNames.ContainsKey([string]$_)) { $platformNames[[string]$_] } else { [string]$_ } } | Sort-Object -Unique)
        if ($blocked.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No enrollment restriction blocks personal devices, so users can enroll their own devices on every platform.' -Expected 'Personal device enrollment is blocked for the platforms where you do not accept BYOD, or you have decided to allow it.'
        }
        $rows = @($blocked | ForEach-Object { [pscustomobject]@{ Platform = $_; 'Personal device enrollment' = 'Blocked' } })
        Complete-CAInvTest -Passed $true -Summary "Personal device enrollment is blocked for $($blocked -join ', ')." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "BYOD enrollment restrictions could not be assessed: $($_.Exception.Message)" }
}
