function Test-MpCAInvIdentity11 {
    [MaesterTest(Id='MP.CA.Inv.Identity-11',Title='Activating an admin role in PIM requires MFA and a justification',Product='entra',Feature='privileged-identity-management',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='T1078.004',Control=('mcsb-v2:IM-6','mcsb-v2:PA-2'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
    $link = [ordered]@{ 'Configure Microsoft Entra role settings in PIM' = 'https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings' }
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CAInvTest -Skipped -Summary 'PIM activation policies require Entra ID P2 or Governance; neither capability is present.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Entra ID P2 or Entra ID Governance') }
        $config = Read-CAInvConfig -Name 'admin-roles'
        # The roles by their template id: a display name can change, and a role that is not found must not drop out without a word.
        $roleIds = Get-CAInvProperty -InputObject $config -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
        $wanted = [ordered]@{}
        foreach ($property in @($roleIds.PSObject.Properties)) { $wanted[[string]$property.Value] = [string]$property.Name }
        if ($wanted.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'The administrator roles in config/admin-roles.json could not be read.' -Fix 'Nothing to fix in your tenant: a file of the pack is missing or damaged. Install the pack again.' }
        $definitions = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)
        # A built-in role has the same id everywhere, so a role that the list leaves out is still asked for by that id.
        $targets = @(foreach ($templateId in $wanted.Keys) {
            $found = @($definitions | Where-Object { $templateId -in [string]$_.id, [string](Get-CAInvProperty -InputObject $_ -Path 'templateId' -Default '') } | Select-Object -First 1)
            if ($found.Count -gt 0) { $found[0] } else { [pscustomobject]@{ id = $templateId; templateId = $templateId; displayName = $wanted[$templateId] } }
        })
        # An authentication context only protects activation when an enabled CA policy targets it with MFA or an authentication
        # strength and reaches the eligible users. With no policy in any state targeting it, Entra falls back to plain MFA
        # as a safety net for a configuration mistake; an off or report-only policy, or an excluded eligible user, switches that off.
        # Learn: the policy must include all users or the eligible users; one on the role itself does not apply during activation.
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $scopeGroups = @{}
        $scopeRoles = @{}
        # The configured emergency accounts change the advice only, never the verdict, so a failed lookup is not an error here.
        $emergency = @{ Read = $false; Ids = @(); Complete = $false }
        function Test-EmergencyAccount($UserId) {
            if (-not $emergency.Read) {
                $emergency.Read = $true
                try {
                    $found = Resolve-CAInvEmergencyAccount
                    $emergency.Ids = @($found.Accounts | ForEach-Object { [string]$_.id })
                    $emergency.Complete = $emergency.Ids.Count -gt 0 -and @($found.Missing).Count -eq 0 -and -not $found.ReadError
                }
                catch { $emergency.Complete = $false }
            }
            $UserId -in $emergency.Ids
        }
        function Get-ContextState($Target, $Claim) {
            $targeting = @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) -contains $Claim })
            if ($targeting.Count -eq 0) { return [pscustomobject]@{ Status = 'NoPolicy'; Excluded = @() } }
            $enabled = @($targeting | Where-Object { $_.state -eq 'enabled' })
            if ($enabled.Count -eq 0) { return [pscustomobject]@{ Status = 'PolicyNotOn'; Excluded = @() } }
            # A policy that blocks leaves no activation without the verification either.
            $enforcing = @($enabled | Where-Object { (Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-CAInvPolicyBlocks -Policy $_) })
            if ($enforcing.Count -eq 0) { return [pscustomobject]@{ Status = 'NoStepUp'; Excluded = @() } }
            # A policy that applies to nobody enforces nothing.
            $enforcing = @($enforcing | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -ne 'Yes' })
            if ($enforcing.Count -eq 0) { return [pscustomobject]@{ Status = 'ReachesNobody'; Excluded = @() } }
            # A policy with a condition, such as a location, asks for MFA only when that condition is met.
            $narrowing = @{}
            foreach ($policy in $enforcing) { $narrowing[[string]$policy.id] = @(Get-CAInvPolicyNarrowing -Policy $policy | ForEach-Object Label) }
            # All users without any exclusion reaches every eligible user, so nothing more has to be read.
            $whole = @($enforcing | Where-Object {
                $users = Get-CAInvProperty -InputObject $_ -Path 'conditions.users' -Default $null
                @(Get-CAInvScopeValue -Users $users -Name 'includeUsers') -contains 'All' -and
                    @('excludeUsers', 'excludeGroups', 'excludeRoles' | ForEach-Object { Get-CAInvScopeValue -Users $users -Name $_ }).Count -eq 0 -and
                    -not (Get-CAInvProperty -InputObject $users -Path 'excludeGuestsOrExternalUsers' -Default $null)
            })
            if (@($whole | Where-Object { $narrowing[[string]$_.id].Count -eq 0 }).Count -gt 0 -or (Get-CAInvPolicyConditionGap -Policies $whole) -eq 'Closed') { return [pscustomobject]@{ Status = 'Enforced'; Excluded = @() } }
            try {
                $eligibleIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                # Eligible users or groups that could not be read never hide a user who is certainly not reached.
                $unread = 0
                $direct = [System.Collections.Generic.List[string]]::new()
                foreach ($instance in @(Read-CAInvGraph -Uri 'roleManagement/directory/roleEligibilityScheduleInstances' -ApiVersion v1.0 `
                        -Filter "roleDefinitionId eq '$($Target.id)'" -QueryParameters @{ '$expand' = 'principal' })) {
                    $principal = Get-CAInvProperty -InputObject $instance -Path 'principal' -Default $null
                    $principalId = [string](Get-CAInvProperty -InputObject $principal -Path 'id' -Default $instance.principalId)
                    # An eligible role-assignable group makes its members eligible.
                    $type = [string](Get-CAInvProperty -InputObject $principal -Path '@odata.type' -Default '')
                    if (-not $type) { $unread++ }
                    elseif ($type -like '*group') {
                        try {
                            foreach ($member in @((Get-CAInvGroupMemberSet -GroupId $principalId).Ids)) { [void]$eligibleIds.Add([string]$member) }
                            # The same read with the type of each member: a user in the group, or a member without a type, counts like a direct one.
                            foreach ($member in @((Read-CAInvIdentityMembership -GroupIds @($principalId) -WithType)[$principalId])) {
                                $memberType = [string](Get-CAInvProperty -InputObject $member -Path 'type' -Default '')
                                $memberId = [string](Get-CAInvProperty -InputObject $member -Path 'id' -Default $member)
                                if (-not $memberType -or $memberType -like '*.user') { $direct.Add($memberId) }
                            }
                        }
                        catch {
                            if (-not (Test-CAInvReadError $_)) { throw }
                            $unread++
                        }
                    }
                    else {
                        [void]$eligibleIds.Add($principalId)
                        if ($type -like '*.user') { $direct.Add($principalId) }
                    }
                }
                # A disabled account cannot activate a role.
                $eligible = if ($eligibleIds.Count -gt 0) { @(Get-CAInvCoverageUser -Id @($eligibleIds)) } else { @() }
                # An eligible user whose account data is missing may be able to activate the role. Agent accounts are left out, as in Get-CAInvCoverageUser.
                $unsure = @()
                if ($eligibleIds.Count -gt 0) {
                    $agentUsers = Get-CAInvAgentUserId
                    $known = @{}
                    foreach ($user in @(Read-CAInvDirectoryUser | Where-Object { $_ -and $_.id -and $eligibleIds.Contains([string]$_.id) })) { $known[[string]$user.id] = $user }
                    $unsure = @(@($known.Values | Where-Object { $_.accountEnabled -isnot [bool] -and [string](Get-CAInvProperty -InputObject $_ -Path '@odata.type' -Default '') -ne '#microsoft.graph.agentUser' }) +
                        @($direct | Sort-Object -Unique | Where-Object { -not $known.ContainsKey($_) } | ForEach-Object { [pscustomobject]@{ id = $_; NotRead = $true } }) | Where-Object { -not $agentUsers.Contains([string]$_.id) })
                }
                if ($eligible.Count -eq 0 -and $unsure.Count -eq 0) {
                    # Without an eligible user the policy itself decides, and it must be certain that it can apply to anybody.
                    $applies = @($enforcing | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -eq 'No' }).Count -gt 0
                    return [pscustomobject]@{ Status = $(if ($unread -gt 0 -or -not $applies) { 'ReachUnknown' } else { 'NobodyEligible' }); Excluded = @() }
                }
                $roleIds = @([string]$Target.id, [string](Get-CAInvProperty -InputObject $Target -Path 'templateId' -Default '') | Where-Object { $_ })
                $scopes = @(foreach ($policy in $enforcing) { ConvertTo-CAInvUserScope -Policy $policy -Groups $scopeGroups -Roles $scopeRoles })
                $onRole = @($scopes | Where-Object { (Test-CAInvPolicyRequiresMfa -Policy $_.Policy) -and @($_.IncludeRoles | Where-Object { $_ -in $roleIds }).Count -gt 0 }).Count -gt 0
                # During activation the user does not hold this role yet, also when it is active from an earlier time (Microsoft Learn),
                # so in a policy it neither includes nor excludes anyone. Other roles count through their active holders.
                foreach ($scope in $scopes) {
                    $scope.IncludeRoles = @($scope.IncludeRoles | Where-Object { $_ -notin $roleIds })
                    $scope.ExcludeRoles = @($scope.ExcludeRoles | Where-Object { $_ -notin $roleIds })
                }
                # Without its user conditions a policy may or may not apply to a user.
                $blind = @($enforcing | Where-Object { -not (Get-CAInvPolicyIdentity -Policy $_).Known } | ForEach-Object { [string]$_.id })
                $partial = 0
                $gaps = @{}
                function Get-Gap($Id) {
                    $key = @($Id) -join '|'
                    if (-not $gaps.ContainsKey($key)) { $gaps[$key] = Get-CAInvPolicyConditionGap -Policies @($enforcing | Where-Object { [string]$_.id -in $Id }) }
                    $gaps[$key]
                }
                $open = @(foreach ($user in @($eligible | Sort-Object userPrincipalName)) {
                    $states = @(foreach ($scope in $scopes) {
                        $id = [string]$scope.Policy.id
                        $state = if ($id -in $blind) { 'Unknown' } else { (Test-CAInvUserInScope -Scope $scope -UserId ([string]$user.id) -GuestType (Get-CAInvUserGuestType -User $user) -Groups $scopeGroups -Roles $scopeRoles).State }
                        [pscustomobject]@{ Id = $id; State = $state; Limits = $narrowing[$id] }
                    })
                    $always = @($states | Where-Object { $_.Limits.Count -eq 0 } | ForEach-Object State)
                    if ($always -contains 'Covered') { continue }
                    # Policies with a condition can cover every activation together, such as MFA inside a location and a block outside it.
                    $limited = @($states | Where-Object { $_.Limits.Count -gt 0 -and $_.State -in 'Covered', 'Unknown' })
                    $certain = @($limited | Where-Object State -eq 'Covered')
                    if ($certain.Count -gt 0 -and (Get-Gap $certain.Id) -eq 'Closed') { continue }
                    if ($always -contains 'Unknown') { $unread++; continue }
                    if ($limited.Count -gt 0 -and (Get-Gap $limited.Id) -ne 'Open') { $partial++; continue }
                    $why = if ($limited.Count -gt 0) { "only under a condition: $(@($limited.Limits | Select-Object -Unique) -join ', ')" } elseif ($states.State -contains 'Excluded') { 'excluded' } else { 'not included' }
                    [pscustomobject]@{ Name = [string]$(if ($user.userPrincipalName) { $user.userPrincipalName } else { $user.id }); Why = $why; Excluded = $why -ne 'not included'; Emergency = (Test-EmergencyAccount ([string]$user.id)) }
                })
                # A policy that applies to such a user anyway leaves nothing open. Without the user object the guest type is not known.
                foreach ($user in $unsure) {
                    $notRead = [bool](Get-CAInvProperty -InputObject $user -Path 'NotRead' -Default $false)
                    $typeUnknown = $notRead -or -not (Get-CAInvProperty -InputObject $user -Path 'userType' -Default '')
                    $reached = @(for ($n = 0; $n -lt $scopes.Count; $n++) {
                        if ([string]$scopes[$n].Policy.id -in $blind) { continue }
                        if ($typeUnknown -and ($scopes[$n].ExcludeAllGuests -or (Get-CAInvProperty -InputObject @($enforcing)[$n] -Path 'conditions.users.excludeGuestsOrExternalUsers' -Default $null))) { continue }
                        if ((Test-CAInvUserInScope -Scope $scopes[$n] -UserId ([string]$user.id) -GuestType (Get-CAInvUserGuestType -User $user) -Groups $scopeGroups -Roles $scopeRoles).State -eq 'Covered') { [string]$scopes[$n].Policy.id }
                    })
                    $closed = @($reached | Where-Object { $narrowing[$_].Count -eq 0 }).Count -gt 0 -or ($reached.Count -gt 1 -and (Get-Gap $reached) -eq 'Closed')
                    if (-not $closed) { $unread++ }
                }
                if ($open.Count -eq 0) { return [pscustomobject]@{ Status = $(if ($unread -gt 0) { 'ReachUnknown' } elseif ($partial -gt 0) { 'ConditionsUnknown' } else { 'Enforced' }); Excluded = @() } }
                [pscustomobject]@{
                    Status = 'NotReached'; Users = @($open); Unread = $unread + $partial; Limited = @($open | Where-Object { $_.Why -like 'only under a condition*' }).Count -gt 0; OnRole = $onRole -and @($open | Where-Object { -not $_.Excluded -and -not $_.Emergency }).Count -gt 0
                    Excluded = @($open | ForEach-Object { "$($_.Name) ($($_.Why)$(if ($_.Emergency) { ', emergency account' }))" })
                    Emergency = @($open | Where-Object Emergency | ForEach-Object Name); Others = @($open | Where-Object { -not $_.Emergency }).Count
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                [pscustomobject]@{ Status = 'ReachUnknown'; Excluded = @(); Error = $_.Exception.Message }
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
            if ($target.id -eq '62e90394-69f5-4237-9190-012177145e10' -or [string](Get-CAInvProperty -InputObject $target -Path 'templateId' -Default '') -eq '62e90394-69f5-4237-9190-012177145e10') {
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
                EligibleUsersNotReached=@($contextState.Excluded)
                EmergencyNotReached=@(Get-CAInvProperty -InputObject $contextState -Path 'Emergency' -Default @())
                OthersNotReached=[int](Get-CAInvProperty -InputObject $contextState -Path 'Others' -Default 0)
                EligibleUnread=[int](Get-CAInvProperty -InputObject $contextState -Path 'Unread' -Default 0)
                ConditionLimits=[bool](Get-CAInvProperty -InputObject $contextState -Path 'Limited' -Default $false)
                PolicyOnThisRole=[bool](Get-CAInvProperty -InputObject $contextState -Path 'OnRole' -Default $false)
                Justification=($enabled -contains 'Justification')
                UsersNotReached=@(Get-CAInvProperty -InputObject $contextState -Path 'Users' -Default @())
                ActivationRules=@($rules | Where-Object { $_.id -in 'Enablement_EndUser_Assignment', 'AuthenticationContext_EndUser_Assignment', 'Approval_EndUser_Assignment' })
            }
        })
        $unreadableText = if ($unreadable.Count -gt 0) { " $($unreadable.Count) of $($targets.Count) role policies could not be read: $($unreadable -join ', ')." } else { '' }
        $unreadableRows = @($unreadable | ForEach-Object { [pscustomobject]@{ Role = $_; 'MFA on activation' = 'Could not be read'; 'Authentication context' = 'Could not be read'; Justification = 'Could not be read'; Approval = 'Could not be read' } })
        $rawData = @($evidence) + @(if ($unreadable.Count -gt 0) { [pscustomobject]@{ UnreadableRoles = @($unreadable); FirstError = $firstError } })
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'No role activation policy could be read, so no role could be judged.' -Table $unreadableRows -Fact ([ordered]@{ 'First error' = $firstError }) -Evidence $rawData -Fix (Get-CAInvReadFix -Permission $permission)
        }
        # The Conditional Access policies behind the authentication contexts that PIM sets.
        $claims = @($evidence | Where-Object AuthenticationContext | ForEach-Object ContextId | Where-Object { $_ } | Sort-Object -Unique)
        $targeting = @($policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @() | Where-Object { $_ -in $claims }).Count -gt 0 })
        $policyRows = @($targeting | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $limits = @(Get-CAInvPolicyNarrowing -Policy $_ | ForEach-Object Label)
            $counted = if ([string](Get-CAInvProperty -InputObject $_ -Path 'state' -Default '') -ne 'enabled') { "No, $($row.State.ToLowerInvariant())" }
                elseif (-not ((Test-CAInvPolicyRequiresMfa -Policy $_) -or (Test-CAInvPolicyBlocks -Policy $_))) { if (Test-CAInvPolicyWeakStrength -Policy $_) { 'No, the authentication strength is not MFA' } else { 'No, does not require MFA' } }
                elseif ($limits.Count -gt 0) { "Only under a condition: $($limits -join ', ')" }
                else { 'Yes' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Context = @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @() | Where-Object { $_ -in $claims }) -join ', '; Counted = $counted }
        })
        if ($targeting.Count -gt 0) { $rawData = @($rawData) + @([pscustomobject]@{ Policies = @(Get-CAInvPolicyEvidence $targeting) }) }
        $userRows = @(foreach ($item in $evidence) {
            foreach ($user in @($item.UsersNotReached | Where-Object { $_ })) {
                [pscustomobject]@{ Account = $user.Name; Role = $item.Role; 'Policy reach' = $user.Why.Substring(0, 1).ToUpperInvariant() + $user.Why.Substring(1); 'Emergency account' = $(if ($user.Emergency) { 'Yes' } else { 'No' }) }
            }
        })
        $rows = @(@($evidence | ForEach-Object {
            # Inside a switch $_ is the value that is matched.
            $open = $_.EligibleUsersNotReached
            $unreadNote = if ($_.EligibleUnread -gt 0) { " ($(Format-CAInvCount $_.EligibleUnread 'other eligible user or group' 'other eligible users or groups') could not be checked)" } else { '' }
            [pscustomobject]@{
                Role = $_.Role
                'MFA on activation' = $_.Mfa
                'Authentication context' = $(switch ($_.ContextStatus) {
                    'Enforced' { 'Yes, enforced' }
                    'NoPolicy' { 'Set, but no Conditional Access policy targets it' }
                    'PolicyNotOn' { 'Set, but every policy for it is off or report-only' }
                    'NoStepUp' { 'Set, but its policy does not require MFA' }
                    'ReachesNobody' { 'Set, but its policy applies to nobody' }
                    'NotReached' { "Set, but no enforcing policy applies to eligible users: $($open.Count)$unreadNote" }
                    'NobodyEligible' { 'Set; no enabled user is eligible, so reach is not tested' }
                    'ConditionsUnknown' { 'Set; not known whether the conditions cover every activation' }
                    'ReachUnknown' { 'Set; could not be read whom the policy reaches' }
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
        # MFA in PIM itself meets the requirement, whatever the policy behind the authentication context does.
        $noStepUp = @($evidence | Where-Object { -not $_.Mfa -and $_.ContextStatus -notin @('Enforced', 'NobodyEligible', 'ReachUnknown', 'ConditionsUnknown') })
        $unknown = @($evidence | Where-Object { $_.ContextStatus -in 'ReachUnknown', 'ConditionsUnknown' -and -not $_.Mfa })
        $facts = [ordered]@{}
        if ($unreadable.Count -gt 0) { $facts['Not read'] = $unreadableText.Trim() }
        $noJustification = @($evidence | Where-Object { -not $_.Justification })
        $gaJudged = @($evidence | Where-Object { $_.Approval -ne 'NotJudged' }).Count -gt 0
        $noApproval = @($evidence | Where-Object Approval -eq 'NotRequired')
        $noApprover = @($evidence | Where-Object Approval -eq 'NoApprover')
        $approvalUnknown = @($evidence | Where-Object Approval -eq 'Unknown')
        $nobodyEligible = @($evidence | Where-Object { -not $_.Mfa -and $_.ContextStatus -eq 'NobodyEligible' })
        if ($nobodyEligible.Count -gt 0) { $facts['Not tested'] = "No enabled user is eligible for $(Format-CAInvNameList -Names @($nobodyEligible.Role)), so whom the policy reaches was not tested there." }
        $common = @{ PolicyTable = $policyRows; UserTable = $userRows; MaxRows = 60; Fact = $facts; Evidence = $rawData }
        $affected = @($targeting | Where-Object { Get-CAInvProperty -InputObject $_ -Path 'id' -Default '' })
        if ($noStepUp.Count -gt 0 -or $noJustification.Count -gt 0 -or $noApproval.Count -gt 0 -or $noApprover.Count -gt 0) {
            $nothing = @($noStepUp | Where-Object ContextStatus -eq 'Off')
            $fallback = @($noStepUp | Where-Object ContextStatus -eq 'NoPolicy')
            $notOn = @($noStepUp | Where-Object { $_.ContextStatus -in @('PolicyNotOn', 'NoStepUp') })
            $nobody = @($noStepUp | Where-Object ContextStatus -eq 'ReachesNobody')
            $notReached = @($noStepUp | Where-Object ContextStatus -eq 'NotReached')
            # The names of the policies that target the contexts of the given roles.
            function Get-PolicyName($Items) { @($targeting | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @() | Where-Object { $_ -in @($Items.ContextId) }).Count -gt 0 } | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'displayName' -Default '') }) }
            $steps = [System.Collections.Generic.List[string]]::new()
            $settings = [ordered]@{}
            $watch = [System.Collections.Generic.List[string]]::new()
            $inPim = @(@($nothing) + @($noJustification) + @($noApproval) + @($noApprover) | ForEach-Object Role | Sort-Object -Unique)
            if ($inPim.Count -gt 0) {
                $steps.Add("Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**, open $(Format-CAInvFixName $inPim), select **Settings** > **Edit** and set the values in the table below.")
                if ($nothing.Count -gt 0) { $settings['On activation, require'] = 'Azure MFA, or a Microsoft Entra Conditional Access authentication context' }
                if ($noJustification.Count -gt 0) { $settings['Require justification on activation'] = 'Selected' }
                if ($noApproval.Count -gt 0 -or $noApprover.Count -gt 0) { $settings['Require approval to activate (Global Administrator)'] = 'Selected, with at least two approvers' }
            }
            if ($fallback.Count -gt 0) {
                $contexts = @($fallback.ContextId | Where-Object { $_ } | Sort-Object -Unique)
                $steps.Add("Go to **Entra ID** > **Conditional Access** > **Policies** and create a policy: all users without the emergency accounts, **Target resources** > **Authentication context** $(Format-CAInvFixName $contexts), grant **Require multifactor authentication** or an authentication strength. Set it to **On**.")
                $watch.Add('Check that the eligible users have an MFA method before the policy asks for it.')
            }
            if ($notOn.Count -gt 0) {
                $steps.Add("Open $(Format-CAInvFixName (Get-PolicyName $notOn)), let it require MFA or an authentication strength that is MFA, not as one option next to another control, and set it to **On**.")
                if (@($notOn | Where-Object ContextStatus -eq 'PolicyNotOn').Count -gt 0) { $watch.Add('While the policy is off or in Report-only, activation asks for no MFA at all.') }
            }
            if ($nobody.Count -gt 0) {
                $names = @(Get-PolicyName $nobody)
                $step = "Open $(Format-CAInvFixName $names) and include all users or the eligible users, except your emergency accounts. Now it applies to nobody."
                $conditions = @($targeting | Where-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'displayName' -Default '') -in $names } | ForEach-Object { Get-CAInvPolicyNarrowing -Policy $_ } | ForEach-Object Label | Select-Object -Unique)
                if ($conditions.Count -gt 0) { $step += " It also has a condition ($($conditions -join ', ')): leave that, and create a second policy for the same context and users without it." }
                $steps.Add($step)
            }
            if ($notReached.Count -gt 0) {
                # Learn: an emergency account holds Global Administrator permanently active; that it needs no other role is our own conclusion.
                $advice = @()
                foreach ($group in @($notReached | Where-Object { $_.EmergencyNotReached.Count -gt 0 } | Group-Object { $_.Approval -ne 'NotJudged' })) {
                    $accounts = @($group.Group.EmergencyNotReached | Sort-Object -Unique)
                    $lead = "$(Format-CAInvFixName $accounts) $(if ($accounts.Count -eq 1) { 'is a configured emergency account. Keep it' } else { 'are configured emergency accounts. Keep them' }) outside the policy"
                    # Only Global Administrator is judged on approval.
                    $advice += if ($group.Group[0].Approval -ne 'NotJudged') { "$lead, and make the Global Administrator assignment permanently active instead of eligible." }
                        else { "$lead, and remove the eligible assignment for $(Format-CAInvNameList -Names @($group.Group.Role)), direct or through a group: an emergency account needs only a permanently active Global Administrator assignment." }
                }
                if ($advice.Count -gt 0) { $steps.Add($advice -join ' ') }
                if (@($notReached | Where-Object OthersNotReached -gt 0).Count -gt 0) {
                    $step = "Bring $(if ($advice.Count -gt 0) { 'every other user' } else { 'each user' }) that the table names under a policy that requires MFA, or remove the eligible assignment."
                    if (-not $emergency.Complete) { $step += ' If one of them is an emergency account, keep it outside the policy and remove the eligible assignment; for Global Administrator, make the assignment permanently active instead.' }
                    if (@($notReached | Where-Object PolicyOnThisRole).Count -gt 0) { $step += ' A policy on the role itself does not work: include all users or the eligible users, except emergency accounts.' }
                    if (@($notReached | Where-Object ConditionLimits).Count -gt 0) { $step += ' For a user marked with a condition, leave that policy and add one for the same context without the condition.' }
                    $steps.Add($step)
                    $watch.Add('Check that these users have an MFA method before the policy asks for it.')
                }
            }
            $missing = @(
                if ($noStepUp.Count -gt 0) { "enforced verification ($($noStepUp.Count))" }
                if ($noJustification.Count -gt 0) { "justification ($($noJustification.Count))" }
                if ($noApproval.Count -gt 0 -or $noApprover.Count -gt 0) { 'approval for Global Administrator' }
            ) -join ', '
            if ($nothing.Count -gt 0) { $facts['No verification'] = "Neither MFA nor an authentication context is required for $(Format-CAInvCount $nothing.Count 'role'), so a compromised account can activate without extra verification." }
            if ($fallback.Count -gt 0) { $facts['Context without a policy'] = 'No policy enforces the authentication context set in PIM. Entra falls back to plain MFA only as a safety net for that configuration mistake.' }
            if ($notOn.Count -gt 0) { $facts['Policy not enforcing'] = 'The policies are off, report-only or require no MFA and no authentication strength that is MFA. The MFA safety net does not apply, so activation needs no MFA.' }
            if ($nobody.Count -gt 0) { $facts['Policy reaches nobody'] = 'The enforcing policies apply to nobody. The MFA safety net does not apply, so activation needs no MFA.' }
            if ($notReached.Count -gt 0) {
                $facts['Users not reached'] = 'The accounts in the account table can activate without that verification and without the MFA safety net.'
                $notChecked = [int]($notReached | Measure-Object EligibleUnread -Sum).Sum
                if ($notChecked -gt 0) { $facts['Not checked'] = "$(Format-CAInvCount $notChecked 'other eligible user or group' 'other eligible users or groups') could not be checked." }
                if (@($notReached | Where-Object ConditionLimits).Count -gt 0) { $facts['Conditions'] = 'A policy with a condition, such as a location, applies only when that condition is met.' }
                if (@($notReached | Where-Object PolicyOnThisRole).Count -gt 0) { $facts['Policy on the role'] = 'A policy that includes the role itself does not apply during activation, because the user does not hold the role yet.' }
            }
            $approvalText = @(
                if ($noApproval.Count -gt 0) { 'Global Administrator can be activated without approval.' }
                if ($noApprover.Count -gt 0) { 'Global Administrator requires approval, but no approver is selected.' }
            )
            if ($approvalText.Count -gt 0) { $facts['Approval'] = $approvalText -join ' ' }
            if ($unknown.Count -gt 0) { $facts['Not known'] = "For $(Format-CAInvCount $unknown.Count 'role') it is not known whether the enforcing Conditional Access policies apply to every eligible user." }
            $bad = @(@($noStepUp) + @($noJustification) + @($noApproval) + @($noApprover) | ForEach-Object Role | Sort-Object -Unique).Count
            $fix = Format-CAInvFix -Goal 'make every assessed role ask for what is required when someone activates it.' -Steps $steps -Settings $settings -WatchOut @($watch | Select-Object -Unique -First 3) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$bad of $(Format-CAInvCount $evidence.Count 'assessed privileged role') can be activated without all requirements. Missing: $missing." -Table $rows -Expected "Every recommended privileged role requires MFA or an enforced authentication context that reaches every eligible user, and a justification.$(if ($gaJudged) { ' Global Administrator also requires approval, with an approver selected.' })" -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($unknown.Count -gt 0) {
            $fix = if (@($unknown | Where-Object ContextStatus -eq 'ReachUnknown').Count -gt 0) { Get-CAInvReadFix -Permission $permission }
                else {
                    Format-CAInvFix -Goal 'make it certain that every activation is covered.' -Steps @(
                        'Use **What If** for an eligible user and the authentication context, with the conditions of the policies in the table.'
                        'Add a policy for the same context without a condition, or remove the condition.'
                        'Run the test again.'
                    ) -Link $link
                }
            return Complete-CAInvTest -Investigate -Undecided -Summary "For $(Format-CAInvCount $unknown.Count 'role') it is not known whether the Conditional Access policies apply to every eligible user. Everything else that was read is fine." -Table $rows -Expected 'The eligible users of every role can be read and a Conditional Access policy that enforces the authentication context applies to each of them.' -Fix $fix @common
        }
        if ($unreadable.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "$($unreadable.Count) of $($targets.Count) role policies could not be read. The others require verification and a justification." -Table $rows -Expected 'Every recommended privileged role policy can be read and requires MFA, or an authentication context enforced by an enabled Conditional Access policy, and a justification on activation.' -Fix (Get-CAInvReadFix -Permission $permission) @common
        }
        if ($approvalUnknown.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'confirm that Global Administrator needs approval.' -Steps @(
                'Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**, open **Global Administrator** and select **Settings**.'
                'Select **Require approval to activate**, choose at least two approvers, save and run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Undecided -Summary 'Every assessed role requires verification and a justification, but the approval setting of Global Administrator was not returned.' -Table $rows -Expected 'The approval rule of the Global Administrator role policy can be read and requires approval, with at least one approver selected.' -Fix $fix @common
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $evidence.Count 'recommended privileged role') require verification and a justification when activated.$(if ($gaJudged) { ' Global Administrator also requires approval.' })" -Table $rows -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "PIM activation-policy assessment incomplete: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
