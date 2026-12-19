function Test-MpCAInvDevice07 {
    [MaesterTest(Id='MP.CA.Inv.Device-07',Title='Device registration and join',Product='entra',Feature='devices',Area='devices',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1098.005',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-registration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $settings = @(Read-CAInvGraph 'policies/deviceRegistrationPolicy')
        if ($settings.Count -ne 1) { throw 'Device registration did not return exactly one policy.' }
        $mfa = [string](Get-CAInvProperty $settings[0] 'multiFactorAuthConfiguration' '')
        if ($mfa -notin @('required', 'notRequired')) {
            return Complete-CAInvTest -Skipped -SkipReason 'Unknown setting value' -Summary "The device registration MFA setting is missing or has an unexpected value: '$mfa'."
        }
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $registration = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
                @(Get-CAInvProperty $_ 'conditions.applications.includeUserActions' @()) -contains 'urn:user:registerdevice'
        })
        $quota = Get-CAInvProperty $settings[0] 'userDeviceQuota'
        $quotaText = if ($null -ne $quota) { "$quota per user" } else { 'Not returned' }
        $legacyText = if ($mfa -eq 'required') { 'On' } else { 'Off' }
        $requiring = @($registration | Where-Object { Test-CAInvPolicyRequiresMfa -Policy $_ })
        $rows = @(
            [pscustomobject]@{ Setting = 'Legacy setting: require MFA to register or join devices'; Value = $legacyText }
            [pscustomobject]@{ Setting = "Enabled CA policies on the 'Register or join devices' user action"; Value = $(if ($registration.Count -eq 0) { 'None' } else { @($registration | ForEach-Object { "$($_.displayName) ($(if ($_ -in $requiring) { 'requires MFA' } else { 'does not require MFA' }))" }) }) }
            [pscustomobject]@{ Setting = 'Device limit per user'; Value = $quotaText }
        )
        $affected = @($registration | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
        $expected = "An enabled Conditional Access policy on the 'Register or join devices' user action requires MFA, and the legacy setting is off."

        # Microsoft requires the legacy setting to be off when a CA policy handles device registration.
        if ($registration.Count -gt 0 -and $mfa -eq 'required') {
            return Complete-CAInvTest -Passed $false -Summary 'The legacy MFA setting for device registration is on while an enabled Conditional Access policy also covers the Register or join devices user action. Microsoft requires the legacy setting to be off in that case; otherwise the policy is not properly enforced.' -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $registration
        }

        if ($mfa -eq 'required') {
            return Complete-CAInvTest -Passed $false -Summary 'MFA for device registration is enforced by the legacy setting only. Microsoft recommends a Conditional Access policy on the Register or join devices user action instead, with the legacy setting off.' -Table $rows -Expected $expected -Evidence $registration
        }

        if ($registration.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'Devices can be registered or joined without MFA: the legacy MFA setting is off and no enabled Conditional Access policy covers the Register or join devices user action.' -Table $rows -Expected $expected -Evidence $registration
        }

        if ($requiring.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary $(if ($registration.Count -eq 1) { 'An enabled Conditional Access policy covers the Register or join devices user action, but it does not require MFA.' } else { 'Enabled Conditional Access policies cover the Register or join devices user action, but none of them requires MFA.' }) -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $registration
        }

        # Microsoft Learn, 'Require multifactor authentication for device registration': include All users, exclude emergency accounts.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        $expected = "$expected Every enabled user is included, and not excluded, by such a policy that sets no risk, location, platform, client app or device filter condition. Only configured emergency accounts and Directory Synchronization Accounts may be left out."
        if ($qualifying.Count -eq 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires MFA to register or join devices' -Plural 'require MFA to register or join devices'
            return Complete-CAInvTest -Passed $false -Summary "MFA is not required at every device registration or join. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
        if ($coverage.Verdict -eq 'Failed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'MFA is not required for every user who registers or joins a device.' -Expected $expected -AffectedObjects $qualifying
        }

        # A proven device limit above 10 is a fact on its own, so it fails even when the user coverage is not measured.
        if ($null -ne $quota -and [int]$quota -gt 10) {
            return Complete-CAInvTest -Passed $false -Summary "Each user may register up to $quota devices, more than the 10 that Microsoft's Zero Trust Assessment (test 21837) recommends." -Table $rows -Expected 'The device limit per user is 10 or less (Microsoft Zero Trust Assessment, test 21837). The Microsoft default is 50.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $registration
        }

        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'MFA is not required for every user who registers or joins a device.' -Expected $expected -AffectedObjects $qualifying
        }

        Complete-CAInvTest -Passed $true -Summary "MFA is required to register or join a device: an enabled Conditional Access policy requires MFA on the Register or join devices user action for every user, and the legacy setting is off.$($coverage.Note)" -Table $rows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $registration
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device registration could not be assessed: $($_.Exception.Message)" }
}
