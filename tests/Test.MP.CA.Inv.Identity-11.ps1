function Test-MpCAInvIdentity11 {
    [MaesterTest(Id='MP.CA.Inv.Identity-11',Title='PIM activation policy (MFA/justification)',Product='entra',Feature='privileged-identity-management',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='T1078.004',Control=('mcsb-v2:IM-6','mcsb-v2:PA-2'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CAInvTest -Skipped -Summary 'PIM activation policies require Entra ID P2 or Governance; neither capability is present.' }
        $config = Read-CAInvConfig -Name 'admin-roles'
        $names = @(Get-CAInvProperty -InputObject $config -Path 'phishingResistantRecommended' -Default @())
        $definitions = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)
        $targets = @($definitions | Where-Object { $_.displayName -in $names })
        if ($targets.Count -eq 0) { $targets = @([pscustomobject]@{ id='62e90394-69f5-4237-9190-012177145e10'; displayName='Global Administrator' }) }
        # An authentication context only protects activation when an enabled CA policy targets it with MFA or an authentication
        # strength and does not exclude the eligible users. With no policy in any state targeting it, Entra falls back to plain MFA
        # as a safety net for a configuration mistake; an off or report-only policy, or an excluded eligible user, switches that off.
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        function Get-ContextState($Target, $Claim) {
            $targeting = @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) -contains $Claim })
            if ($targeting.Count -eq 0) { return [pscustomobject]@{ Status = 'NoPolicy'; Excluded = @() } }
            $enabled = @($targeting | Where-Object { $_.state -eq 'enabled' })
            if ($enabled.Count -eq 0) { return [pscustomobject]@{ Status = 'PolicyNotOn'; Excluded = @() } }
            $enforcing = @($enabled | Where-Object { Test-CAInvPolicyRequiresMfa -Policy $_ })
            if ($enforcing.Count -eq 0) { return [pscustomobject]@{ Status = 'NoStepUp'; Excluded = @() } }
            # A policy that includes only custom or deleted roles applies to nobody (Microsoft Learn).
            $reach = @($enforcing | ForEach-Object { [pscustomobject]@{ Policy = $_; Nobody = Get-CAInvCustomRoleOnly -Policy $_ } })
            $enforcing = @($reach | Where-Object Nobody -ne 'Yes' | ForEach-Object Policy)
            if ($enforcing.Count -eq 0) { return [pscustomobject]@{ Status = 'ReachesNobody'; Excluded = @() } }
            # Policies that certainly apply to somebody; of the others a role definition could not be read.
            $sure = @($reach | Where-Object Nobody -eq 'No' | ForEach-Object Policy)
            $whenIncluded = if ($sure.Count -gt 0) { 'Enforced' } else { 'ReachUnknown' }
            $roleIds = @([string]$Target.id, [string](Get-CAInvProperty -InputObject $Target -Path 'templateId' -Default '') | Where-Object { $_ })
            $hasExclusion = @($enforcing | Where-Object {
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeUsers' -Default @()).Count -gt 0 -or
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @()).Count -gt 0 -or
                @(@(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeRoles' -Default @()) | Where-Object { $_ -in $roleIds }).Count -gt 0
            }).Count -gt 0
            if (-not $hasExclusion) { return [pscustomobject]@{ Status = $whenIncluded; Excluded = @() } }
            try {
                $instances = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleEligibilityScheduleInstances' -ApiVersion v1.0 `
                        -Filter "roleDefinitionId eq '$($Target.id)'" -QueryParameters @{ '$expand' = 'principal' })
                $userNames = @{}
                $groupIds = [System.Collections.Generic.List[string]]::new()
                foreach ($instance in $instances) {
                    $principal = Get-CAInvProperty -InputObject $instance -Path 'principal' -Default $null
                    $principalId = [string](Get-CAInvProperty -InputObject $principal -Path 'id' -Default $instance.principalId)
                    $type = [string](Get-CAInvProperty -InputObject $principal -Path '@odata.type' -Default '')
                    if ($type -like '*group') { $groupIds.Add($principalId) }
                    elseif ($type -like '*user') {
                        $userNames[$principalId] = [string](Get-CAInvProperty -InputObject $principal -Path 'userPrincipalName' -Default (Get-CAInvProperty -InputObject $principal -Path 'displayName' -Default ''))
                    }
                }
                # An eligible role-assignable group makes its members eligible.
                $groupMembers = Read-CAInvIdentityMembership -GroupIds @($groupIds)
                foreach ($id in $groupIds) { foreach ($member in @($groupMembers[$id])) { if (-not $userNames.ContainsKey([string]$member)) { $userNames[[string]$member] = '' } } }
                $excludeGroupIds = @($enforcing | ForEach-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @()) })
                $excludeMembers = Read-CAInvIdentityMembership -GroupIds $excludeGroupIds
                # An eligible user is unprotected only when every enforcing policy excludes them.
                function Get-ExcludedId($Set) { @($userNames.Keys | Where-Object {
                    $userId = $_
                    @($Set | Where-Object {
                        $policy = $_
                        $userId -in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @()) -or
                        @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @()) | Where-Object { $_ -in $roleIds }).Count -gt 0 -or
                        @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()) | Where-Object { $userId -in @($excludeMembers[$_]) }).Count -gt 0
                    }).Count -eq $Set.Count
                } | Sort-Object) }
                $excludedIds = @(Get-ExcludedId $enforcing)
                if ($excludedIds.Count -eq 0) {
                    # Only a policy in doubt may still apply to them.
                    if ($sure.Count -gt 0 -and $sure.Count -lt $enforcing.Count -and @(Get-ExcludedId $sure).Count -gt 0) { return [pscustomobject]@{ Status = 'ExclusionUnknown'; Excluded = @() } }
                    return [pscustomobject]@{ Status = $whenIncluded; Excluded = @() }
                }
                $resolved = Resolve-CAInvName -Id @($excludedIds | Where-Object { -not $userNames[$_] })
                $excluded = @($excludedIds | ForEach-Object { if ($userNames[$_]) { $userNames[$_] } else { $resolved[$_] } })
                [pscustomobject]@{ Status = 'ExcludesEligible'; Excluded = $excluded }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                [pscustomobject]@{ Status = 'ExclusionUnknown'; Excluded = @(); Error = $_.Exception.Message }
            }
        }
        $unreadable = [System.Collections.Generic.List[string]]::new()
        $firstError = $null
        $evidence = @(foreach ($target in $targets) {
            $filter = "scopeId eq '/' and scopeType eq 'DirectoryRole' and roleDefinitionId eq '$($target.id)'"
            try {
                $assignments = @(Read-CAInvGraph -Uri 'policies/roleManagementPolicyAssignments' -ApiVersion v1.0 -Filter $filter `
                        -QueryParameters @{ '$expand' = 'policy($expand=rules)' })
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unreadable.Add([string]$target.displayName)
                if (-not $firstError) { $firstError = $_.Exception.Message }
                continue
            }
            $rules = @(Get-CAInvProperty -InputObject ($assignments | Select-Object -First 1) -Path 'policy.rules' -Default @())
            if ($rules.Count -eq 0) {
                $unreadable.Add([string]$target.displayName)
                continue
            }
            $enablement = $rules | Where-Object id -eq 'Enablement_EndUser_Assignment' | Select-Object -First 1
            $context = $rules | Where-Object id -eq 'AuthenticationContext_EndUser_Assignment' | Select-Object -First 1
            $enabled = @(Get-CAInvProperty -InputObject $enablement -Path 'enabledRules' -Default @())
            $contextOn = [bool](Get-CAInvProperty -InputObject $context -Path 'isEnabled' -Default $false)
            $claim = [string](Get-CAInvProperty -InputObject $context -Path 'claimValue' -Default '')
            $contextState = if (-not $contextOn) { [pscustomobject]@{ Status = 'Off'; Excluded = @() } }
                elseif (-not $claim) { [pscustomobject]@{ Status = 'NoPolicy'; Excluded = @() } }
                else { Get-ContextState -Target $target -Claim $claim }
            # Microsoft's example settings require approval for Global Administrator; no other role is judged on it.
            $approval = 'NotJudged'
            if ($target.id -eq '62e90394-69f5-4237-9190-012177145e10' -or [string](Get-CAInvProperty -InputObject $target -Path 'templateId' -Default '') -eq '62e90394-69f5-4237-9190-012177145e10' -or $target.displayName -eq 'Global Administrator') {
                $approvalRule = $rules | Where-Object id -eq 'Approval_EndUser_Assignment' | Select-Object -First 1
                $approvalRequired = Get-CAInvProperty -InputObject $approvalRule -Path 'setting.isApprovalRequired' -Default $null
                if ($approvalRequired -isnot [bool]) { $approval = 'Unknown' }
                elseif (-not $approvalRequired) { $approval = 'NotRequired' }
                else {
                    $approverCount = 0
                    foreach ($stage in @(Get-CAInvProperty -InputObject $approvalRule -Path 'setting.approvalStages' -Default @() | Where-Object { $_ })) {
                        $approverCount += @(Get-CAInvProperty -InputObject $stage -Path 'primaryApprovers' -Default @() | Where-Object { $_ }).Count
                    }
                    $approval = if ($approverCount -ge 1) { 'Required' } else { 'NoApprover' }
                }
            }
            [pscustomobject]@{
                Role=$target.displayName; Mfa=($enabled -contains 'MultiFactorAuthentication')
                Approval=$approval
                AuthenticationContext=$contextOn
                ContextId=$claim
                ContextStatus=$contextState.Status
                ContextEnforcedByCa=($contextState.Status -eq 'Enforced')
                ExcludedEligibleUsers=@($contextState.Excluded)
                Justification=($enabled -contains 'Justification')
            }
        })
        $unreadableText = if ($unreadable.Count -gt 0) { " $($unreadable.Count) of $($targets.Count) role policies could not be read: $($unreadable -join ', ')." } else { '' }
        $unreadableRows = @($unreadable | ForEach-Object { [pscustomobject]@{ Role = $_; 'MFA on activation' = 'Could not be read'; 'Authentication context' = 'Could not be read'; Justification = 'Could not be read'; Approval = 'Could not be read' } })
        $rawData = @($evidence) + @(if ($unreadable.Count -gt 0) { [pscustomobject]@{ UnreadableRoles = @($unreadable); FirstError = $firstError } })
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No PIM role policy readable' -Summary "No role activation policy could be read.$unreadableText First error: $firstError"
        }
        $rows = @(@($evidence | ForEach-Object {
            [pscustomobject]@{
                Role = $_.Role
                'MFA on activation' = $_.Mfa
                'Authentication context' = $(switch ($_.ContextStatus) {
                    'Enforced' { 'Yes, enforced by a Conditional Access policy' }
                    'NoPolicy' { 'Set, but no Conditional Access policy targets it; Entra falls back to plain MFA as a safety net' }
                    'PolicyNotOn' { 'Set, but every policy that targets it is off or report-only; no MFA safety net' }
                    'NoStepUp' { 'Set, but no enabled policy that targets it requires MFA or an authentication strength; no MFA safety net' }
                    'ReachesNobody' { 'Set, but every enabled policy that enforces it includes only custom or deleted roles, so it applies to nobody; no MFA safety net' }
                    'ExcludesEligible' { "Set, but the enforcing policy excludes eligible users: $($_.ExcludedEligibleUsers -join ', ')" }
                    'ReachUnknown' { 'Set, but a role definition could not be read, so it is not known whether the enforcing policy applies to anybody' }
                    'ExclusionUnknown' { 'Enforced by a Conditional Access policy, but it could not be read whether it applies to every eligible user' }
                    default { 'No' }
                })
                Justification = $_.Justification
                Approval = $(switch ($_.Approval) {
                    'Required' { 'Yes' }
                    'NoApprover' { 'Required, but no approver is selected' }
                    'NotRequired' { 'No' }
                    'Unknown' { 'Not returned' }
                    default { 'Not judged' }
                })
            }
        }) + $unreadableRows)
        $noStepUp = @($evidence | Where-Object { (-not $_.Mfa -and $_.ContextStatus -notin @('Enforced', 'ExclusionUnknown', 'ReachUnknown')) -or $_.ContextStatus -eq 'ExcludesEligible' })
        # With MFA in PIM itself it does not matter whether the policy applies to anybody.
        $unknown = @($evidence | Where-Object { $_.ContextStatus -eq 'ExclusionUnknown' -or ($_.ContextStatus -eq 'ReachUnknown' -and -not $_.Mfa) })
        $unknownText = if ($unknown.Count -gt 0) { " For $(Format-CAInvCount $unknown.Count 'role') it could not be read whether the enforcing Conditional Access policy applies to every eligible user." } else { '' }
        $noJustification = @($evidence | Where-Object { -not $_.Justification })
        $gaJudged = @($evidence | Where-Object { $_.Approval -ne 'NotJudged' }).Count -gt 0
        $noApproval = @($evidence | Where-Object Approval -eq 'NotRequired')
        $noApprover = @($evidence | Where-Object Approval -eq 'NoApprover')
        $approvalUnknown = @($evidence | Where-Object Approval -eq 'Unknown')
        if ($noStepUp.Count -gt 0 -or $noJustification.Count -gt 0 -or $noApproval.Count -gt 0 -or $noApprover.Count -gt 0) {
            function Format-Roles($Items, $Singular, $Plural) { "$(Format-CAInvCount @($Items).Count 'role') $(if (@($Items).Count -eq 1) { $Singular } else { $Plural })" }
            $nothing = @($noStepUp | Where-Object ContextStatus -eq 'Off')
            $fallback = @($noStepUp | Where-Object ContextStatus -eq 'NoPolicy')
            $notOn = @($noStepUp | Where-Object { $_.ContextStatus -in @('PolicyNotOn', 'NoStepUp') })
            $excludes = @($noStepUp | Where-Object ContextStatus -eq 'ExcludesEligible')
            $parts = @()
            if ($nothing.Count -gt 0) { $parts += "$(Format-Roles $nothing 'requires' 'require') neither MFA nor an authentication context, so a compromised account can activate $(if ($nothing.Count -eq 1) { 'it' } else { 'them' }) without extra verification" }
            if ($fallback.Count -gt 0) { $parts += "$(Format-Roles $fallback 'uses' 'use') an authentication context that no Conditional Access policy targets, so no policy enforces the authentication context set in PIM; Entra falls back to plain MFA only as a safety net for that configuration mistake" }
            if ($notOn.Count -gt 0) { $parts += "$(Format-Roles $notOn 'uses' 'use') an authentication context whose Conditional Access policies are off, report-only or require no MFA or authentication strength, so the MFA safety net does not apply and activation needs no MFA" }
            $nobody = @($noStepUp | Where-Object ContextStatus -eq 'ReachesNobody')
            if ($nobody.Count -gt 0) { $parts += "$(Format-Roles $nobody 'uses' 'use') an authentication context whose enforcing Conditional Access policies include only custom or deleted roles, so they apply to nobody, the MFA safety net does not apply and activation needs no MFA" }
            if ($excludes.Count -gt 0) { $parts += "$(Format-Roles $excludes 'uses' 'use') an authentication context whose enforcing Conditional Access policy excludes eligible users ($(@($excludes | ForEach-Object { "$($_.Role): $($_.ExcludedEligibleUsers -join ', ')" }) -join '; ')), so they activate without that verification and without the MFA safety net" }
            if ($noJustification.Count -gt 0) { $parts += "$(Format-Roles $noJustification 'does' 'do') not require a justification" }
            if ($noApproval.Count -gt 0) { $parts += 'Global Administrator can be activated without approval' }
            if ($noApprover.Count -gt 0) { $parts += 'Global Administrator requires approval, but no approver is selected' }
            return Complete-CAInvTest -Passed $false -Summary "When someone activates a privileged role in PIM: $($parts -join '. ').$unknownText$unreadableText" -Table $rows -Expected "Every recommended privileged role requires MFA, or an authentication context enforced by an enabled Conditional Access policy that excludes none of its eligible users, and a justification on activation.$(if ($gaJudged) { ' Global Administrator also requires approval, with at least one approver selected.' }) Change this under the role settings in PIM." -Evidence $rawData
        }
        if ($unknown.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Every role policy we could read requires step-up verification and a justification, but for $(Format-CAInvCount $unknown.Count 'role') it could not be read whether the enforcing Conditional Access policy applies to every eligible user.$unreadableText" -Table $rows -Expected 'The eligible users of every role can be read and none is excluded from the Conditional Access policy that enforces the authentication context.' -Evidence $rawData
        }
        if ($unreadable.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Every role policy we could read requires step-up verification and a justification, but some could not be read.$unreadableText" -Table $rows -Expected 'Every recommended privileged role policy can be read and requires MFA, or an authentication context enforced by an enabled Conditional Access policy, and a justification on activation.' -Evidence $rawData
        }
        if ($approvalUnknown.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Approval setting not returned' -Summary 'Every recommended privileged role requires step-up verification and a justification, but the approval setting of Global Administrator was not returned.' -Table $rows -Expected 'The approval rule of the Global Administrator role policy can be read and requires approval, with at least one approver selected.' -Evidence $rawData
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $evidence.Count 'recommended privileged role') require MFA, or an authentication context enforced by an enabled Conditional Access policy, and a justification when activated.$(if ($gaJudged) { ' Global Administrator also requires approval.' })" -Table $rows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "PIM activation-policy assessment incomplete: $($_.Exception.Message)" }
}
