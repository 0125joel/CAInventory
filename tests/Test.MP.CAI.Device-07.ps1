function Test-MpCaiDevice07 {
    [MaesterTest(Id='MP.CAI.Device-07',Title='Device registration and join',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $settings = @(Read-CaiGraph 'policies/deviceRegistrationPolicy')
        if ($settings.Count -ne 1) { throw 'Device registration did not return exactly one policy.' }
        $mfa = [string](Get-CaiProperty $settings[0] 'multiFactorAuthConfiguration' '')
        if ($mfa -notin @('required', 'notRequired')) {
            return Complete-CaiTest -Investigate -Summary "Device-registration MFA configuration is missing or unrecognized: '$mfa'."
        }
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $registration = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
                @(Get-CaiProperty $_ 'conditions.applications.includeUserActions' @()) -contains 'urn:user:registerdevice'
        })
        $quota = Get-CaiProperty $settings[0] 'userDeviceQuota'
        if (($registration.Count -gt 0 -and $mfa -eq 'required') -or
            ($registration.Count -eq 0 -and $mfa -ne 'required') -or
            ($null -ne $quota -and [int]$quota -gt 10)) {
            return Complete-CaiTest -Investigate -Summary "Review device registration: legacy MFA=$mfa; enabled registration-action policies=$($registration.Count); device quota=$quota." -Evidence $registration
        }
        Complete-CaiTest -Passed $true -Summary "Device-registration legacy MFA=$mfa; enabled registration-action policies=$($registration.Count); quota=$quota. Policy grant and effective scope were not verified." -Evidence $registration
    }
    catch { Complete-CaiTest -Investigate -Summary "Device registration could not be assessed: $($_.Exception.Message)" }
}
