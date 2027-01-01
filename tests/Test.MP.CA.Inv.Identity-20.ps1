function Test-MpCAInvIdentity20 {
    [MaesterTest(Id='MP.CA.Inv.Identity-20',Title='No managed-device requirement that guests cannot meet',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/b2b-fundamentals',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    $link = [ordered]@{ 'Conditional Access for external users' = 'https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access' }
    try {
        # Learn: external users authenticate in their home tenant, so each one is counted through every route that reaches it.
        $external = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest', 'b2bCollaborationMember')
        if ($external.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary 'Your tenant has no enabled external users (B2B collaboration guests or members), so this check does not apply.' -Evidence @([pscustomobject]@{ externalUsers = @() }) -Fix 'Nothing to fix: there is no external user to judge.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $deviceClaims = @('compliantDevice', 'domainJoinedDevice')
        # A device policy is an enabled policy whose grant needs a managed device. Under OR, another control that satisfies the grant makes it not one.
        $devicePolicies = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $device = @($controls | Where-Object { $_ -in $deviceClaims })
            if ($device.Count -eq 0) { continue }
            $operator = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND')
            if (-not (Test-CAInvPolicyRequiresControl -Policy $policy -Control $deviceClaims)) { continue }
            [pscustomobject]@{ Policy = $policy; Claims = $device; Operator = $operator }
        })
        # Learn: a policy for an authentication context does not touch the sign-in of a guest. Excluding guests from it would grant them the context without a control.
        $stepUp = @($devicePolicies | Where-Object { (Test-CAInvPolicyOnlyStepUp $_.Policy) -or (Test-CAInvPolicyNoTarget $_.Policy) })
        $devicePolicies = @($devicePolicies | Where-Object { $_ -notin $stepUp })
        # Reach: the external users each device policy applies to. Unknown means a group or role could not be read,
        # or the policy is limited to specific external tenants.
        $groups = @{}
        $roleSets = @{}
        $reach = @(foreach ($entry in $devicePolicies) {
            $scope = ConvertTo-CAInvUserScope -Policy $entry.Policy -Groups $groups -Roles $roleSets
            $reached = [System.Collections.Generic.List[object]]::new()
            $unknownUsers = [System.Collections.Generic.List[object]]::new()
            foreach ($user in $external) {
                $result = Test-CAInvUserInScope -Scope $scope -UserId ([string]$user.id) -GuestType (Get-CAInvUserGuestType -User $user) -Groups $groups -Roles $roleSets
                if ($result.State -eq 'Covered') { $reached.Add($user) }
                elseif ($result.State -eq 'Unknown') { $unknownUsers.Add([pscustomobject]@{ User = $user; Reason = "$($result.Via) $($result.Id)" }) }
            }
            [pscustomobject]@{ Policy = $entry.Policy; Claims = $entry.Claims; Operator = $entry.Operator; Reached = @($reached); Unknown = @($unknownUsers); Trust = '' }
        })
        # Trust: a claim counts only for the field it names. Under AND every claim must be accepted, under OR one.
        # Learn: a value that a partner does not set (null) follows the default setting.
        function Test-DeviceClaimTrusted($Settings, $Claims, $Operator, $Fallback) {
            $flags = @($Claims | ForEach-Object {
                $field = if ($_ -eq 'compliantDevice') { 'isCompliantDeviceAccepted' } else { 'isHybridAzureADJoinedDeviceAccepted' }
                $own = Get-CAInvProperty -InputObject $Settings -Path "inboundTrust.$field" -Default $null
                if ($null -eq $own -and $Fallback) { $own = Get-CAInvProperty -InputObject $Fallback -Path "inboundTrust.$field" -Default $false }
                $own -eq $true
            })
            if ($Operator -eq 'OR') { return ($flags -contains $true) }
            -not ($flags -contains $false)
        }
        $default = $null
        $partners = @()
        if (@($reach | Where-Object { $_.Reached.Count -gt 0 }).Count -gt 0) {
            $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
            $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)
            if ($default.Count -ne 1) { throw 'Cross-tenant default trust unavailable.' }
            foreach ($row in @($reach | Where-Object { $_.Reached.Count -gt 0 })) {
                if (Test-DeviceClaimTrusted -Settings $default[0] -Claims $row.Claims -Operator $row.Operator) { $row.Trust = 'Default' }
                elseif (@($partners | Where-Object { Test-DeviceClaimTrusted -Settings $_ -Claims $row.Claims -Operator $row.Operator -Fallback $default[0] }).Count -gt 0) { $row.Trust = 'Partner' }
                else { $row.Trust = 'None' }
            }
        }
        $labels = @{ compliantDevice = 'compliant device'; domainJoinedDevice = 'hybrid joined device' }
        $trustLabels = @{ None = 'None'; Partner = 'Some partners'; Default = 'Default settings' }
        $rows = @(
            foreach ($row in @($reach | Where-Object { $_.Reached.Count -gt 0 })) {
                $joiner = if ($row.Operator -eq 'OR') { ' or ' } else { ' and ' }
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; State = (Get-CAInvPolicyRow -Policy $row.Policy).State; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = $row.Reached.Count; Trust = $trustLabels[$row.Trust] }
            }
            foreach ($row in @($reach | Where-Object { $_.Unknown.Count -gt 0 })) {
                $joiner = if ($row.Operator -eq 'OR') { ' or ' } else { ' and ' }
                $reasons = (@($row.Unknown | ForEach-Object { $_.Reason } | Sort-Object -Unique) -join ', ')
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; State = (Get-CAInvPolicyRow -Policy $row.Policy).State; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = "$($row.Unknown.Count) not known: $reasons"; Trust = '' }
            }
        )
        $expected = 'External users are excluded from managed-device requirements, or their home tenants are trusted for compliant or hybrid joined devices in the cross-tenant access settings.'
        $none = @($reach | Where-Object { $_.Reached.Count -gt 0 -and $_.Trust -eq 'None' })
        $partnerOnly = @($reach | Where-Object { $_.Reached.Count -gt 0 -and $_.Trust -eq 'Partner' })
        $defaultOnly = @($reach | Where-Object { $_.Reached.Count -gt 0 -and $_.Trust -eq 'Default' })
        $unknownReasons = @($reach | ForEach-Object { $_.Unknown } | ForEach-Object { $_.Reason } | Sort-Object -Unique)
        $unknownCount = @($reach | ForEach-Object { $_.Unknown } | ForEach-Object { [string]$_.User.id } | Select-Object -Unique).Count
        $facts = [ordered]@{}
        if ($stepUp.Count -gt 0) { $facts['Not counted'] = "$(Get-CAInvStepUpNote @($stepUp | ForEach-Object Policy))$(if (@($stepUp | Where-Object { Test-CAInvPolicyOnlyStepUp $_.Policy }).Count -gt 0) { ' An external user it applies to needs a managed device for that step.' })" }
        $limitNote = Get-CAInvPolicyLimitNote @($reach | Where-Object { $_.Reached.Count -gt 0 } | ForEach-Object { $_.Policy })
        if ($limitNote) { $facts['Applies to part of the sign-ins'] = $limitNote }
        if ($unknownCount -gt 0) { $facts['Not known'] = "For $(Format-CAInvCount $unknownCount 'external user') a group, role or specific external tenant could not be resolved." }
        $raw = [ordered]@{ policies = @(Get-CAInvPolicyEvidence @(@($devicePolicies) + $stepUp | ForEach-Object Policy)); externalUsers = @(Get-CAInvGuestEvidenceUser $external) }
        if ($default) { $raw['trustDefault'] = @($default); $raw['trustPartners'] = @($partners) }
        $common = @{ Table = $rows; Fact = $facts; Evidence = @([pscustomobject]$raw) }
        # Who is behind one set of policies: counted for the summary, listed below the policies.
        function Get-ReachedCount($Entries) { @($Entries | ForEach-Object { $_.Reached } | ForEach-Object { [string]$_.id } | Select-Object -Unique).Count }
        if ($none.Count -gt 0) {
            $noneRules = @($none | ForEach-Object { $_.Policy })
            # A report-only policy of the target set stops nobody yet.
            $timing = Get-CAInvPolicyTiming $noneRules
            $when = switch ($timing.When) { 'Now' { if ($none.Count -eq 1) { ' that is on' } else { ' that are on' } } 'Mixed' { ", of which $($timing.On) $(if ($timing.On -eq 1) { 'is' } else { 'are' }) on" } default { ", $($timing.Once)" } }
            $fix = Format-CAInvFix -Goal "stop asking external users for a managed device in $(Format-CAInvFixName @($noneRules | ForEach-Object displayName))." -Steps @(
                'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                'Under **Users** > **Exclude**, select **Guest or external users** with the values below, then save.'
                'Check with **What If** for one user in the table that the policy no longer applies.'
            ) -Settings ([ordered]@{ 'Guest or external user types' = 'B2B collaboration guest users and B2B collaboration member users'; 'External organizations' = 'All' }) -WatchOut @(
                'External users then reach these resources from any device. Make sure that they must do MFA (`MP.CA.Inv.Identity-21`).'
                'Trusting the devices of a partner instead keeps users of other tenants blocked, and the check then asks for a review.'
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Get-ReachedCount $none) of $($external.Count) external users cannot meet the managed-device requirement of $(Format-CAInvCount $none.Count 'policy' 'policies')$when." -UserTable @(Get-CAInvGuestReachUserRow -Reach $none) -Expected $expected -AffectedObjects $noneRules -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($partnerOnly.Count -gt 0) {
            $partnerRules = @($partnerOnly | ForEach-Object { $_.Policy })
            $fix = Format-CAInvFix -Goal 'confirm that every home tenant of your external users is trusted for the device claim.' -Steps @(
                'In the table of users, the home domain stands before `#EXT#` in the user name.'
                'Go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Organizational settings**.'
                'Check that each home tenant is listed and that its inbound **Trust settings** accept the claim in the column Requires.'
                'All trusted: this is fine. The check keeps asking, because a user object does not name the home tenant.'
                "Not all trusted: add the trust, or exclude **Guest or external users** from $(Format-CAInvFixName @($partnerRules | ForEach-Object displayName))."
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary "$(Get-ReachedCount $partnerOnly) of $($external.Count) external users must use a managed device$(switch (($timing = Get-CAInvPolicyTiming $partnerRules).When) { 'Later' { " $($timing.Once)" } 'Mixed' { ', or will once every policy is on' } }). Only some partners are trusted for that device claim." -UserTable @(Get-CAInvGuestReachUserRow -Reach $partnerOnly) -Expected $expected -AffectedObjects $partnerRules -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($defaultOnly.Count -gt 0) {
            $defaultRules = @($defaultOnly | ForEach-Object { $_.Policy })
            $fix = Format-CAInvFix -Goal 'decide whether you want to trust the device management of every tenant.' -Steps @(
                'Go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Default settings** and select **Edit inbound defaults** > **Trust settings**.'
                'It is fine when you trust compliant or hybrid joined devices from every tenant on purpose. Check that one user in the table can sign in.'
                "Otherwise clear the trust there, add it per partner under **Organizational settings**, and exclude the other external users from $(Format-CAInvFixName @($defaultRules | ForEach-Object displayName))."
            ) -WatchOut 'Clearing the default trust blocks external users of tenants that you did not add.' -Link $link
            return Complete-CAInvTest -Investigate -Summary "$(Get-ReachedCount $defaultOnly) of $($external.Count) external users must use a managed device$(switch (($timing = Get-CAInvPolicyTiming $defaultRules).When) { 'Later' { " $($timing.Once)" } 'Mixed' { ', or will once every policy is on' } }). Only your default settings trust that claim, for every organization without its own setting." -UserTable @(Get-CAInvGuestReachUserRow -Reach $defaultOnly) -Expected $expected -AffectedObjects $defaultRules -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($unknownCount -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "Not measured: for $unknownCount of $($external.Count) external users it is not known whether a managed-device policy applies." -Fix (Get-CAInvGuestUnknownFix -Reason $unknownReasons) @common
        }
        $facts['Policies'] = if ($devicePolicies.Count -eq 0) { "No policy that is on requires a compliant or hybrid joined device$(if ($stepUp.Count -gt 0) { ' at sign-in' })." }
            else { "$(Format-CAInvCount $devicePolicies.Count 'policy' 'policies') that $(if ($devicePolicies.Count -eq 1) { 'is' } else { 'are' }) on $(if ($devicePolicies.Count -eq 1) { 'requires' } else { 'require' }) a managed device; none applies to an external user." }
        Complete-CAInvTest -Passed $true -Summary "None of your $(Format-CAInvCount $external.Count 'external user') is asked for a managed device at sign-in." -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest device-policy exposure could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
