function Test-MpCaiDevice05 {
    [MaesterTest(Id='MP.CAI.Device-05',Title='Default compliance action for unmanaged devices',Severity='High',Service='Graph',Product='entra',Control=('cis-m365:4.1','nist-800-53-r5:CM-6'),Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) {
            return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected; this compliance setting cannot be assessed.'
        }
        $settings = @(Read-CaiGraph 'deviceManagement/settings' -ApiVersion beta)
        if ($settings.Count -ne 1) { throw 'Device management did not return exactly one settings object.' }
        $secure = Get-CaiProperty $settings[0] 'secureByDefault'
        if ($null -eq $secure -or $secure -isnot [bool]) {
            return Complete-CaiTest -Skipped -Summary 'The secureByDefault setting is absent or not a boolean.'
        }
        Complete-CaiTest -Passed $secure -Summary "Mark devices without a compliance policy as not compliant: $secure."
    }
    catch { Complete-CaiTest -Investigate -Summary "Default compliance action could not be assessed: $($_.Exception.Message)" }
}
