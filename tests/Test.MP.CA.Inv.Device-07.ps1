function Test-MpCAInvDevice07 {
    [MaesterTest(Id='MP.CA.Inv.Device-07',Title='Device registration and join',Product='entra',Feature='devices',Area='devices',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1098.005',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-registration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.DeviceConfiguration', 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $settings = @(Read-CAInvGraph 'policies/deviceRegistrationPolicy')
        if ($settings.Count -ne 1) { throw 'Device registration did not return exactly one policy.' }
        # Learn (deviceRegistrationPolicy): with noDeviceRegistrationMembership on both, nobody can register or join a device.
        $allowed = [string](Get-CAInvProperty $settings[0] 'azureADJoin.allowedToJoin.@odata.type' ''), [string](Get-CAInvProperty $settings[0] 'azureADRegistration.allowedToRegister.@odata.type' '')
        if (@($allowed | Where-Object { $_ -notlike '*noDeviceRegistrationMembership' }).Count -eq 0) {
            $rows = @([pscustomobject]@{ Setting = 'Users may join devices to Microsoft Entra'; Value = 'None' }, [pscustomobject]@{ Setting = 'Users may register their devices with Microsoft Entra'; Value = 'None' })
            return Complete-CAInvTest -Passed $true -Summary 'Nobody may register or join a device in your tenant, so there is nothing to require MFA for.' -Table $rows -Evidence $settings -Fix 'Nothing to fix. Set up the policy before you allow this again.'
        }
        $mfa = [string](Get-CAInvProperty $settings[0] 'multiFactorAuthConfiguration' '')
        if ($mfa -notin @('required', 'notRequired')) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "The device registration MFA setting is missing or has an unexpected value: '$mfa'." -Evidence $settings -Fix 'Run the test again: Graph did not return a known value.'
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
        $expected = "A policy that is on requires MFA on the 'Register or join devices' user action, and the legacy setting is off."

        # What is shown: every policy on the user action, also one in report-only or off, which could be switched on.
        $onAction = @($policies | Where-Object { @(Get-CAInvProperty $_ 'conditions.applications.includeUserActions' @()) -contains 'urn:user:registerdevice' })
        $policyRows = @($onAction | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $labels = @(Get-CAInvPolicyNarrowing -Policy $_ | ForEach-Object Label)
            $counted = if ([string]$_.state -ne 'enabled') { "No, $(if ([string]$_.state -eq 'disabled') { 'off' } else { 'report-only' })" }
                elseif (-not (Test-CAInvPolicyRequiresMfa -Policy $_)) { 'No, does not require MFA' }
                elseif ($labels.Count -gt 0) { "No, narrowed by $($labels -join ', ')" }
                else { 'Yes' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Counted = $counted }
        })
        $facts = [ordered]@{}
        if ($onAction.Count -eq 0) { $facts['Policies'] = 'None covers the Register or join devices user action.' }
        $raw = @([pscustomobject]@{ deviceRegistrationPolicy = $settings[0]; policies = @(Get-CAInvPolicyEvidence $onAction) })
        $shown = @{ PolicyTable = $policyRows; Table = $rows; Fact = $facts; Evidence = $raw }

        # A device limit above 10 fails too: every other fix names it, so one round is enough.
        $limitStep = if ($null -ne $quota -and [int]$quota -gt 10) { 'Also set **Maximum number of devices per user** under **Entra ID** > **Devices** > **Device settings** to 10 or less.' }
        $limitText = if ($limitStep) { "`n`n$limitStep" }
        $ready = @($onAction | Where-Object { [string]$_.state -ne 'enabled' -and (Test-CAInvPolicyRequiresMfa -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 } | ForEach-Object { [string]$_.displayName })
        $link = [ordered]@{ 'Require MFA for device registration' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-device-registration' }
        $policySettings = [ordered]@{
            'Users, include'        = 'All users'
            'Users, exclude'        = 'Emergency accounts'
            'Target resources'      = 'User actions: Register or join devices'
            'Conditions'            = 'None'
            'Grant'                 = 'Require multifactor authentication'
        }
        $legacyOff = 'Right after the policy is on, go to **Entra ID** > **Devices** > **Device settings** and set **Require multifactor authentication to register or join devices with Microsoft Entra ID** to **No**.'
        $strengthen = if ($registration.Count -gt 0 -and @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 }).Count -eq 0) {
            "Open $(Format-CAInvFixName @($registration | ForEach-Object displayName)): set **Grant** to **Require multifactor authentication** as the only control, include **All users** and remove the conditions."
        }
        $makePolicy = @(
            if ($ready.Count -gt 0) { "In **Entra ID** > **Conditional Access** > **Policies**, open $(Format-CAInvFixName $ready), check that it includes all users and set it to **On**." }
            elseif ($registration.Count -eq 0) { 'In **Entra ID** > **Conditional Access** > **Policies** > **New policy**, set the values in the table. Test in **Report-only**, then set it to **On**.' }
            else { $strengthen }
        )

        # Microsoft requires the legacy setting to be off when a CA policy handles device registration.
        if ($registration.Count -gt 0 -and $mfa -eq 'required') {
            $fix = Format-CAInvFix -Goal 'require MFA through Conditional Access only, with the legacy setting off.' -Steps @(
                $strengthen
                $legacyOff
                $limitStep
            ) -WatchOut 'With the legacy setting on, Microsoft says the policy is not properly enforced.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'The legacy MFA setting for device registration is on while a policy that is on covers the same user action. Microsoft requires the legacy setting to be off.' -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @shown
        }

        if ($mfa -eq 'required') {
            $fix = Format-CAInvFix -Goal 'replace the legacy setting with a Conditional Access policy.' -Steps @(
                $makePolicy
                $legacyOff
                $limitStep
            ) -Settings $(if ($ready.Count -eq 0) { $policySettings }) -WatchOut 'Do not switch the legacy setting off before the policy is on.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'MFA for device registration is enforced by the legacy setting only. Microsoft recommends a Conditional Access policy instead.' -Expected $expected -Fix $fix @shown
        }

        if ($registration.Count -eq 0) {
            $fix = Get-CAInvPolicyFix -Goal 'create a policy that requires MFA to register or join devices.' -Settings $policySettings -Ready $ready -Link $link
            $fix += $limitText
            return Complete-CAInvTest -Passed $false -Summary 'Devices can be registered or joined without MFA: the legacy setting is off and no policy that is on covers this user action.' -Expected $expected -Fix $fix @shown
        }

        if ($requiring.Count -eq 0) {
            $fix = Format-CAInvFix -Goal "require MFA in $(Format-CAInvFixName @($registration | ForEach-Object displayName))." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                'Set **Grant** to **Require multifactor authentication**, not as one option next to another control.'
                'Check that it includes **All users**, excludes only emergency accounts and sets no conditions.'
                $limitStep
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary $(if ($registration.Count -eq 1) { '1 policy that is on covers device registration, but it does not require MFA.' } else { "$($registration.Count) policies that are on cover device registration, but none of them requires MFA." }) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @shown
        }

        # Microsoft Learn, 'Require multifactor authentication for device registration': include All users, exclude emergency accounts.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        $expected = "$expected It includes every enabled user and sets no conditions. Only emergency accounts and Directory Synchronization Accounts may be left out."
        if ($qualifying.Count -eq 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires MFA to register or join devices' -Plural 'require MFA to register or join devices'
            $fix = Get-CAInvPolicyFix -Goal 'require MFA for every device registration.' -Settings $policySettings -Narrowed @($narrowed | ForEach-Object displayName) -Link $link
            $fix += $limitText
            return Complete-CAInvTest -Passed $false -Summary "MFA is not required at every device registration or join. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
        if ($null -ne $quota -and [int]$quota -gt 10) { $facts['Device limit'] = "$quota per user, above 10." }
        $common = @{ EvidenceMore = @{ deviceRegistrationPolicy = $settings[0] }; Coverage = $coverage; Lead = 'MFA is not required for every user who registers or joins a device.'; Expected = $expected; AffectedObjects = $qualifying; PolicyTable = $policyRows; Fact = $facts; Goal = 'bring the users in the table under a policy that already requires MFA here.'; Link = $link; Permission = $permission }
        if ($coverage.Verdict -eq 'Failed') {
            if ($limitStep) { $common.Fix = Format-CAInvFix -Goal $common.Goal -Steps @(@(Get-CAInvCoverageStep -Coverage $coverage -Policies $qualifying -Permission $permission) + $limitStep) -WatchOut (Get-CAInvCoverageWatchOut -Coverage $coverage) -Link $link }
            return Complete-CAInvUserCoverage @common
        }

        # A proven device limit above 10 is a fact on its own, so it fails even when the user coverage is not measured.
        if ($null -ne $quota -and [int]$quota -gt 10) {
            $fix = Format-CAInvFix -Goal 'lower the device limit per user to 10 or less.' -Steps @(
                'Go to **Entra ID** > **Devices** > **Device settings**.'
                'Change the setting in the table.'
            ) -Settings ([ordered]@{ 'Maximum number of devices per user' = '10 or less' }) -WatchOut 'People who set up devices for others need another way, such as a device enrollment manager account.'
            return Complete-CAInvTest -Passed $false -Summary "Each user may register up to $quota devices, more than the 10 that Microsoft's Zero Trust Assessment (test 21837) recommends." -Expected 'The device limit per user is 10 or less (Microsoft Zero Trust Assessment, test 21837). The Microsoft default is 50.' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @shown
        }

        if ($coverage.Verdict -ne 'Passed') { return Complete-CAInvUserCoverage @common }

        # A limit that Graph does not return is not proven to be 10 or less.
        if ($null -eq $quota) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'MFA is required to register or join a device, but Graph did not return the device limit per user.' -Expected 'The device limit per user is 10 or less (Microsoft Zero Trust Assessment, test 21837).' -Fix 'Run the test again. Still not returned? Look at **Maximum number of devices per user** under **Entra ID** > **Devices** > **Device settings**.' @shown
        }

        Complete-CAInvTest -Passed $true -Summary "A policy that is on requires MFA to register or join a device, and the legacy setting is off.$($coverage.Note)" -PolicyTable $policyRows -Table $rows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ deviceRegistrationPolicy = $settings[0]; policies = @(Get-CAInvPolicyEvidence $onAction); users = @($coverage.Evidence) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Device registration could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
