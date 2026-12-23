function Test-MpCAInvIdentity24 {
    [MaesterTest(Id='MP.CA.Inv.Identity-24',Title='No app protection or approved client app required from external users',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='High',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/authentication-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # Learn: a B2B user's device is managed by the home tenant, so Require approved client app and Require app protection policy cannot be applied to external users.
        $external = @(Get-CAInvCoverageUser -GuestType 'b2bCollaborationGuest', 'b2bCollaborationMember')
        if ($external.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No external users' -Summary 'Your tenant has no enabled external users (B2B collaboration guests or members), so this check does not apply.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $mamClaims = @('approvedApplication', 'compliantApplication')
        # An app policy is an enabled policy whose grant needs an approved app or app protection. Under OR, another control that satisfies the grant makes it not one.
        $mamPolicies = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $mam = @($controls | Where-Object { $_ -in $mamClaims })
            if ($mam.Count -eq 0) { continue }
            $operator = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND')
            $strength = [bool](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            if ($operator -eq 'OR' -and ($strength -or $controls.Count -ne $mam.Count)) { continue }
            [pscustomobject]@{ Policy = $policy; Claims = $mam; Operator = $operator }
        })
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
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = $row.Reached.Count }
            }
            foreach ($row in @($reach | Where-Object { $_.Unknown.Count -gt 0 })) {
                $joiner = if ($row.Operator -eq 'OR') { ' or ' } else { ' and ' }
                $reasons = (@($row.Unknown | ForEach-Object { $_.Reason } | Sort-Object -Unique) -join ', ')
                [pscustomobject]@{ Policy = (Get-CAInvPolicyRow -Policy $row.Policy).Policy; Requires = (@($row.Claims | ForEach-Object { $labels[[string]$_] }) -join $joiner); 'External users reached' = "$($row.Unknown.Count) not known: $reasons" }
            }
        )
        $expected = 'External users are excluded from every policy that requires an approved client app or an app protection policy.'
        $unknownCount = @($reach | ForEach-Object { $_.Unknown } | ForEach-Object { [string]$_.User.id } | Select-Object -Unique).Count
        if ($hits.Count -gt 0) {
            $unknownNote = if ($unknownCount -gt 0) { " For $(Format-CAInvCount $unknownCount 'external user') it is not known whether such a policy applies, because a group or role could not be read or the policy is limited to specific external tenants." } else { '' }
            $hitRules = @($hits | ForEach-Object { $_.Policy })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $hits.Count 'enabled policy' 'enabled policies') $(if ($hits.Count -eq 1) { 'requires' } else { 'require' }) an approved client app or app protection policy from external users. Microsoft does not support these controls for B2B users: only their home tenant can manage their device, so they are blocked.$unknownNote" -Table $rows -Expected $expected -AffectedObjects $hitRules -AffectedObjectType ConditionalAccess -Evidence $hitRules
        }
        if ($unknownCount -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Guest scope not read' -Summary "For $(Format-CAInvCount $unknownCount 'external user') it is not known whether a policy that requires an approved client app or app protection policy applies, because a group or role could not be read or the policy is limited to specific external tenants." -Table $rows
        }
        Complete-CAInvTest -Passed $true -Summary "No enabled policy that requires an approved client app or app protection policy applies to any of your $(Format-CAInvCount $external.Count 'external user')."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether external users need app protection or an approved client app could not be checked: $($_.Exception.Message)" }
}
