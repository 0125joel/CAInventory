function Test-MpCAInvIdentity24 {
    [MaesterTest(Id='MP.CA.Inv.Identity-24',Title='No app protection or approved client app required from external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='High',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        # Learn: a B2B user's device is managed by the home tenant, so Require approved client app and Require app protection policy cannot be applied to external users.
        $external = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest', 'b2bCollaborationMember')
        if ($external.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No external users' -Summary 'Your tenant has no enabled external users (B2B collaboration guests or members), so this check does not apply.' -Evidence @([pscustomobject]@{ externalUsers = @() }) -Fix 'Nothing to fix: there is no external user to judge.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $mamClaims = @('approvedApplication', 'compliantApplication')
        # An app policy is an enabled policy whose grant needs an approved app or app protection. Under OR, another control that satisfies the grant makes it not one.
        $mamPolicies = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $mam = @($controls | Where-Object { $_ -in $mamClaims })
            if ($mam.Count -eq 0) { continue }
            $operator = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND')
            if (-not (Test-CAInvPolicyRequiresControl -Policy $policy -Control $mamClaims)) { continue }
            [pscustomobject]@{ Policy = $policy; Claims = $mam; Operator = $operator }
        })
        # Learn: a policy for an authentication context does not touch the sign-in of a guest. Excluding guests from it would grant them the context without a control.
        $stepUp = @($mamPolicies | Where-Object { (Test-CAInvPolicyOnlyStepUp $_.Policy) -or (Test-CAInvPolicyNoTarget $_.Policy) })
        $mamPolicies = @($mamPolicies | Where-Object { $_ -notin $stepUp })
        # Reach: the external users each app policy applies to. Unknown means a group or role could not be read,
        # or the policy is limited to specific external tenants. No cross-tenant read: trust cannot make these controls work.
        $groups = @{}
        $roleSets = @{}
        $reach = @(foreach ($entry in $mamPolicies) {
            $scope = ConvertTo-CAInvUserScope -Policy $entry.Policy -Groups $groups -Roles $roleSets
            $reached = [System.Collections.Generic.List[object]]::new()
            $unknownUsers = [System.Collections.Generic.List[object]]::new()
            foreach ($user in $external) {
                $result = Test-CAInvUserInScope -Scope $scope -UserId ([string]$user.id) -GuestType (Get-CAInvUserGuestType -User $user) -Groups $groups -Roles $roleSets
                if ($result.State -eq 'Covered') { $reached.Add($user) }
                elseif ($result.State -eq 'Unknown') { $unknownUsers.Add([pscustomobject]@{ User = $user; Reason = "$($result.Via) $($result.Id)" }) }
            }
            [pscustomobject]@{ Policy = $entry.Policy; Claims = $entry.Claims; Operator = $entry.Operator; Reached = @($reached); Unknown = @($unknownUsers) }
        })
        $labels = @{ approvedApplication = 'approved client app'; compliantApplication = 'app protection policy' }
        $hits = @($reach | Where-Object { $_.Reached.Count -gt 0 })
        $rows = @(
            foreach ($row in $hits) {
                $joiner = if ($row.Operator -eq 'OR') { ' or ' } else { ' and ' }
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; State = (Get-CAInvPolicyRow -Policy $row.Policy).State; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = $row.Reached.Count }
            }
            foreach ($row in @($reach | Where-Object { $_.Unknown.Count -gt 0 })) {
                $joiner = if ($row.Operator -eq 'OR') { ' or ' } else { ' and ' }
                $reasons = (@($row.Unknown | ForEach-Object { $_.Reason } | Sort-Object -Unique) -join ', ')
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; State = (Get-CAInvPolicyRow -Policy $row.Policy).State; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = "$($row.Unknown.Count) not known: $reasons" }
            }
        )
        $expected = 'External users are excluded from every policy that requires an approved client app or an app protection policy.'
        $unknownReasons = @($reach | ForEach-Object { $_.Unknown } | ForEach-Object { $_.Reason } | Sort-Object -Unique)
        $unknownCount = @($reach | ForEach-Object { $_.Unknown } | ForEach-Object { [string]$_.User.id } | Select-Object -Unique).Count
        $facts = [ordered]@{}
        if ($stepUp.Count -gt 0) { $facts['Not counted'] = "$(Get-CAInvStepUpNote @($stepUp | ForEach-Object Policy))$(if (@($stepUp | Where-Object { Test-CAInvPolicyOnlyStepUp $_.Policy }).Count -gt 0) { ' An external user it applies to needs an approved app or app protection for that step.' })" }
        $limitNote = Get-CAInvPolicyLimitNote @($reach | Where-Object { $_.Reached.Count -gt 0 } | ForEach-Object { $_.Policy })
        if ($limitNote) { $facts['Applies to part of the sign-ins'] = $limitNote }
        if ($unknownCount -gt 0) { $facts['Not known'] = "For $(Format-CAInvCount $unknownCount 'external user') a group, role or specific external tenant could not be resolved." }
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence @(@($mamPolicies) + $stepUp | ForEach-Object Policy)); externalUsers = @(Get-CAInvGuestEvidenceUser $external) })
        $common = @{ Table = $rows; Fact = $facts; Evidence = $evidence }
        if ($hits.Count -gt 0) {
            $hitRules = @($hits | ForEach-Object { $_.Policy })
            $timing = Get-CAInvPolicyTiming $hitRules
            $effect = switch ($timing.When) { 'Now' { 'are blocked' } 'Mixed' { 'are blocked, or will be once every policy is on' } default { "will be blocked $($timing.Once)" } }
            if ($limitNote) { $effect = $effect -replace 'blocked', 'blocked where the policy applies' }
            $that = switch ($timing.When) { 'Now' { if ($hits.Count -eq 1) { ' that is on' } else { ' that are on' } } 'Mixed' { ", of which $($timing.On) $(if ($timing.On -eq 1) { 'is' } else { 'are' }) on," } }
            $blocked = @($hits | ForEach-Object { $_.Reached } | ForEach-Object { [string]$_.id } | Select-Object -Unique).Count
            $facts['Why'] = 'Microsoft does not support these controls for external users: only their home tenant can manage their device.'
            # Learn: since 2026-06-30 a policy with Require approved client app can only be turned off or deleted.
            $readOnly = @($hits | Where-Object { 'approvedApplication' -in $_.Claims } | ForEach-Object { [string]$_.Policy.displayName })
            $editable = @($hits | Where-Object { 'approvedApplication' -notin $_.Claims } | ForEach-Object { [string]$_.Policy.displayName })
            $fix = Format-CAInvFix -Goal "keep external users out of $(Format-CAInvFixName @($hitRules | ForEach-Object displayName))." -Steps @(
                if ($editable.Count -gt 0) {
                    "Go to **Entra ID** > **Conditional Access** > **Policies** and open $(if ($readOnly.Count -gt 0) { Format-CAInvFixName $editable } else { 'the policy' })."
                    'Under **Users** > **Exclude**, select **Guest or external users** with the values below, then save.'
                }
                if ($readOnly.Count -gt 0) {
                    "$(Format-CAInvFixName $readOnly) $(if ($readOnly.Count -eq 1) { 'asks' } else { 'ask' }) for **Require approved client app**. Since June 30, 2026 such a policy can only be turned off or deleted. Make a new policy with the same settings and controls, but with **Require app protection policy** in place of **Require approved client app**, and the external users below under **Exclude**."
                    'Check the new policy in **Report-only**, set it to **On**, and then turn the old one off.'
                }
                'Protect external users with controls that work for them: MFA (`MP.CA.Inv.Identity-21`), a sign-in frequency (`MP.CA.Inv.Identity-26`) or limited web access (`MP.CA.Inv.Condition-17`).'
            ) -Settings ([ordered]@{ 'Guest or external user types' = 'B2B collaboration guest users and B2B collaboration member users'; 'External organizations' = 'All' }) `
                -WatchOut @(
                    'Do not add MFA as an alternative in the same policy. Your own users could then skip app protection too.'
                    if ($readOnly.Count -gt 0) { 'An app that does not support app protection is blocked by the new policy.' }
                ) `
                -Link ([ordered]@{ 'Conditional Access for external users' = 'https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access#mobile-application-management-policies' })
            return Complete-CAInvTest -Passed $false -Summary "$blocked of $($external.Count) external users $($effect): $(Format-CAInvCount $hits.Count 'policy' 'policies')$that $(if ($hits.Count -eq 1) { 'asks' } else { 'ask' }) them for an approved app or app protection." -UserTable @(Get-CAInvGuestReachUserRow -Reach $hits) -Expected $expected -AffectedObjects $hitRules -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($unknownCount -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Guest scope not read' -Summary "Not measured: for $unknownCount of $($external.Count) external users it is not known whether an app protection requirement applies." -Fix (Get-CAInvGuestUnknownFix -Reason $unknownReasons) @common
        }
        $facts['Policies'] = if ($mamPolicies.Count -eq 0) { "No policy that is on requires an approved client app or app protection$(if ($stepUp.Count -gt 0) { ' at sign-in' })." }
            else { "$(Format-CAInvCount $mamPolicies.Count 'policy' 'policies') that $(if ($mamPolicies.Count -eq 1) { 'is' } else { 'are' }) on $(if ($mamPolicies.Count -eq 1) { 'requires' } else { 'require' }) it; none applies to an external user." }
        Complete-CAInvTest -Passed $true -Summary "None of your $(Format-CAInvCount $external.Count 'external user') is asked for an approved client app or app protection at sign-in." -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether external users need app protection or an approved client app could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
