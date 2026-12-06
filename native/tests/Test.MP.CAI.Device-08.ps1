function Test-MpCaiDevice08 {
    [MaesterTest(Id='MP.CAI.Device-08',Title='BYOD enrollment restriction',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.IntunePlan1) { return Complete-CaiTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $configs = @(Read-CaiGraph 'deviceManagement/deviceEnrollmentConfigurations' |
            Where-Object { (Get-CaiProperty $_ '@odata.type' '') -match 'PlatformRestriction' })
        $keys = @('iosRestriction', 'androidRestriction', 'androidForWorkRestriction', 'windowsRestriction', 'macOSRestriction')
        $blocked = @(foreach ($config in $configs) {
            foreach ($key in $keys) {
                if (Get-CaiProperty $config "$key.personalDeviceEnrollmentBlocked" $false) {
                    $key -replace 'Restriction$', ''
                }
            }
            # Single-platform restrictions expose one platformRestriction plus platformType instead of the per-platform blocks.
            if ((Get-CaiProperty $config 'platformRestriction.personalDeviceEnrollmentBlocked' $false) -eq $true) {
                [string](Get-CaiProperty $config 'platformType' 'unknown platform')
            }
        })
        $blocked = @($blocked | Sort-Object -Unique)
        if ($blocked.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'No personal-device enrollment block was observed; deliberately assess BYOD risk.'
        }
        Complete-CaiTest -Passed $true -Summary "At least one restriction blocks personal enrollment for: $($blocked -join ', '). Full platform and target coverage is not established."
    }
    catch { Complete-CaiTest -Investigate -Summary "BYOD enrollment restrictions could not be assessed: $($_.Exception.Message)" }
}
