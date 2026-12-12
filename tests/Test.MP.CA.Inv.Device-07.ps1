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
            return Complete-CAInvTest -Investigate -Summary "The device registration MFA setting is missing or has an unexpected value: '$mfa'." -Expected "The device registration policy returns 'required' or 'notRequired' for its MFA setting."
        }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $registration = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
                @(Get-CAInvProperty $_ 'conditions.applications.includeUserActions' @()) -contains 'urn:user:registerdevice'
        })
        $quota = Get-CAInvProperty $settings[0] 'userDeviceQuota'
        $quotaText = if ($null -ne $quota) { "$quota per user" } else { 'Not returned' }
        $legacyText = if ($mfa -eq 'required') { 'On' } else { 'Off' }
        $rows = @(
            [pscustomobject]@{ Setting = 'Legacy setting: require MFA to register or join devices'; Value = $legacyText }
            [pscustomobject]@{ Setting = "Enabled CA policies on the 'Register or join devices' user action"; Value = $(if ($registration.Count -eq 0) { 'None' } else { @($registration | ForEach-Object { $_.displayName }) }) }
            [pscustomobject]@{ Setting = 'Device limit per user'; Value = $quotaText }
        )
        $affected = @($registration | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })

        if ($registration.Count -eq 0 -and $mfa -ne 'required') {
            return Complete-CAInvTest -Passed $false -Summary 'Devices can be registered or joined without MFA: the legacy MFA setting is off and no enabled Conditional Access policy covers the Register or join devices user action.' -Table $rows -Expected "MFA is required once when a device is registered or joined: either an enabled CA policy on the 'Register or join devices' user action that requires MFA (with the legacy setting off), or the legacy setting on." -Evidence $registration
        }

        # Microsoft requires the legacy setting to be off when a CA policy handles device registration.
        if ($registration.Count -gt 0 -and $mfa -eq 'required') {
            return Complete-CAInvTest -Investigate -Summary 'The legacy MFA setting for device registration is on while an enabled Conditional Access policy also covers the Register or join devices user action. Microsoft requires the legacy setting to be off in that case.' -Table $rows -Expected 'MFA for device registration is enforced in one place: the legacy setting off and the CA policy on, or the other way round.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $registration
        }

        if ($null -ne $quota -and [int]$quota -gt 10) {
            return Complete-CAInvTest -Passed $false -Summary "Each user may register up to $quota devices, more than the 10 that CIS Microsoft 365 Foundations Benchmark 5.1.4.2 recommends." -Table $rows -Expected 'The device limit per user is 10 or less (CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.1.4.2). The Microsoft default is 50.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $registration
        }

        $how = if ($registration.Count -gt 0) { "an enabled Conditional Access policy covers the Register or join devices user action and the legacy setting is off" } else { 'the legacy MFA setting is on' }
        Complete-CAInvTest -Passed $true -Summary "MFA is required to register or join a device: $how." -Table $rows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $registration
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device registration could not be assessed: $($_.Exception.Message)" }
}
