function Test-MpCAInvDevice07 {
    [MaesterTest(Id='MP.CA.Inv.Device-07',Title='Device registration and join',Product='entra',Feature='devices',Area='devices',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-registration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $settings = @(Read-CAInvGraph 'policies/deviceRegistrationPolicy')
        if ($settings.Count -ne 1) { throw 'Device registration did not return exactly one policy.' }
        $mfa = [string](Get-CAInvProperty $settings[0] 'multiFactorAuthConfiguration' '')
        if ($mfa -notin @('required', 'notRequired')) {
            return Complete-CAInvTest -Investigate -Summary "Device-registration MFA configuration is missing or unrecognized: '$mfa'."
        }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $registration = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
                @(Get-CAInvProperty $_ 'conditions.applications.includeUserActions' @()) -contains 'urn:user:registerdevice'
        })
        $quota = Get-CAInvProperty $settings[0] 'userDeviceQuota'

        if ($registration.Count -eq 0 -and $mfa -ne 'required') {
            return Complete-CAInvTest -Passed $false -Summary "Device registration and join require no MFA: the legacy setting is $mfa and no enabled CA policy targets the register-device user action. Device quota=$quota." -Evidence $registration
        }

        # Microsoft requires the legacy setting to be off when a CA policy handles device registration.
        if ($registration.Count -gt 0 -and $mfa -eq 'required') {
            return Complete-CAInvTest -Investigate -Summary "Device-registration MFA setting ($mfa) conflicts with an enabled CA policy that targets the register-device user action. Policy grant and effective scope must be verified. Device quota=$quota." -Evidence $registration
        }

        if ($null -ne $quota -and [int]$quota -gt 10) {
            return Complete-CAInvTest -Investigate -Summary "Device-registration quota is above 10 ($quota). Device quota enforcement may be too permissive." -Evidence $registration
        }

        Complete-CAInvTest -Passed $true -Summary "Device-registration legacy MFA=$mfa; enabled registration-action policies=$($registration.Count); quota=$quota. Policy grant and effective scope were not verified." -Evidence $registration
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device registration could not be assessed: $($_.Exception.Message)" }
}
