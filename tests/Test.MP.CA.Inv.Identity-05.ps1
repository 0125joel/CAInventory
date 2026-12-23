function Test-MpCAInvIdentity05 {
    [MaesterTest(Id='MP.CA.Inv.Identity-05',Title='Sync account excluded from CA',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $syncTemplate = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
        $holders = @($roles | Where-Object { $_.roleTemplate -eq $syncTemplate -or $_.roleName -eq 'Directory Synchronization Accounts' })
        if ($holders.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No account holds the Directory Synchronization Accounts role. That is normal without Entra Connect or Cloud Sync.' -Evidence ([pscustomobject]@{ roleAssignmentsRead = $roles.Count; syncRoleHolders = @() }) -Fix 'Nothing to fix: there is no synchronization account to judge.' }
        $allHolders = $holders
        # Learn: Conditional Access policies scoped to users do not apply to service principals or to agents.
        $holders = @($holders | Where-Object { $_.principalType -notin '#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity', '#microsoft.graph.agentIdentityBlueprintPrincipal', '#microsoft.graph.agentUser' })
        if ($holders.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'Only applications hold the Directory Synchronization Accounts role. Policies for users do not apply to them, so there is no account to exclude.' -Evidence $allHolders -Fix 'Nothing to fix: there is no synchronization account to judge.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $excludedBy = @{}
        foreach ($policy in @($policies | Where-Object { $_.state -eq 'enabled' })) { $excludedBy[[string]$policy.id] = Get-CAInvPolicyExcludedId -Policy $policy }
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($holder in $holders) {
            # Conditional Access sees only roles on the whole tenant.
            $heldRoles = @($roles | Where-Object { $_.principalId -eq $holder.principalId -and [string](Get-CAInvProperty $_ 'directoryScopeId' '/') -eq '/' } | ForEach-Object { $_.roleTemplate })
            foreach ($policy in $policies) {
                if ($policy.state -ne 'enabled') { continue }
                try {
                    $apps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeApplications' -Default @())
                    $stepUps = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) +
                        @(Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.includeUserActions' -Default @())
                    if ($apps.Count -eq 0 -and $stepUps.Count -gt 0) { continue }
                    # An excluded sync role excludes every holder, also an eligible one that is not active now.
                    if ($syncTemplate -in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @())) { continue }
                    $excludedIds = $excludedBy[[string]$policy.id]
                    if ($excludedIds.Ids.Contains([string]$holder.principalId)) { continue }
                    # A policy that does not include the account cannot block it, whatever it excludes.
                    $includeUsers = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
                    $included = $includeUsers -contains 'All' -or $includeUsers -contains $holder.principalId
                    $groupUnread = ''
                    # A role that is included and excluded reaches nobody.
                    $excludedRoles = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @())
                    foreach ($roleId in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ -and $_ -notin $excludedRoles })) {
                        if ($included) { break }
                        # A custom role in a policy includes nobody (Microsoft Learn).
                        $reach = Get-CAInvPolicyRoleHolder -RoleId ([string]$roleId)
                        $direct = $roleId -in $heldRoles
                        # The account can also hold the role through a group.
                        if (-not $direct -and $reach.Error) { if (-not $groupUnread) { $groupUnread = $reach.Error }; continue }
                        if (-not $direct -and -not $reach.Set.Contains([string]$holder.principalId)) { continue }
                        $kind = Get-CAInvPolicyRoleKind -RoleId ([string]$roleId)
                        if ($kind -eq 'BuiltIn') { $included = $true }
                        elseif ($kind -eq 'Unknown' -and -not $groupUnread) { $groupUnread = "The definition of role $roleId could not be read, so it is not known whether the policy applies to its holders." }
                    }
                    foreach ($groupId in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ })) {
                        if ($included) { break }
                        try { if ((Get-CAInvGroupMemberSet -GroupId ([string]$groupId)).Ids.Contains([string]$holder.principalId)) { $included = $true } }
                        catch {
                            if (-not (Test-CAInvReadError $_)) { throw }
                            if (-not $groupUnread) { $groupUnread = [string]$_.Exception.Message }
                        }
                    }
                    if (-not $included -and $groupUnread) { throw $groupUnread }
                    if (-not $included) { continue }
                    $doubt = Get-CAInvExclusionDoubt -Excluded $excludedIds -UserId ([string]$holder.principalId)
                    if ($doubt) { throw $doubt }
                    [pscustomobject]@{
                        Principal=$holder.principalId; Name=$holder.principalName; Policy=$policy.displayName
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unread.Add($_.Exception.Message)
                }
            }
        })
        $rows = @($evidence | Sort-Object Policy | ForEach-Object {
            [pscustomobject]@{
                Account   = $(if ($_.Name) { $_.Name } else { $_.Principal })
                Policy    = $_.Policy
                Exclusion = 'Not excluded'
            }
        })
        $affected = @($evidence | ForEach-Object { [pscustomobject]@{ id = $_.Principal; displayName = $(if ($_.Name) { $_.Name } else { $_.Principal }) } })
        $accountCount = @($evidence | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
        $policyCount = @($evidence | ForEach-Object { [string]$_.Policy } | Select-Object -Unique).Count
        $accountText = "$(Format-CAInvCount $accountCount 'synchronization account') $(if ($accountCount -eq 1) { 'is' } else { 'are' })"
        $expected = 'Every account with the Directory Synchronization Accounts role is excluded from every policy that is on, includes it and targets apps.'
        if ($evidence.Count -gt 0) {
            $facts = [ordered]@{}
            $unreadNote = Format-CAInvUnreadNote -Reasons $unread -Singular 'policy check'
            if ($unreadNote) { $facts['Not checked'] = $unreadNote.Trim() }
            $policyNames = Format-CAInvFixName @($evidence | Sort-Object Policy | ForEach-Object Policy)
            $fix = Format-CAInvFix -Goal "exclude the synchronization role from $policyNames." -Steps @(
                "Go to **Entra ID** > **Conditional Access** > **Policies** and open $policyNames."
                'Under **Users** > **Exclude** > **Directory roles**, select **Directory Synchronization Accounts** and save.'
                'Check that the next synchronization succeeds.'
            ) -WatchOut @(
                'Exclude the role, not the account: a reinstall of Entra Connect can replace the account.'
                'Does a person hold this role? Remove it from that person: the exclusion would let them skip the policy.'
            ) -Link ([ordered]@{ 'Plan a Conditional Access deployment' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/plan-conditional-access' })
            $affectedPolicies = @($policies | Where-Object { $_.displayName -in @($evidence.Policy) })
            return Complete-CAInvTest -Passed $false -Summary "$accountText not excluded from $(Format-CAInvCount $policyCount 'policy' 'policies') that $(if ($policyCount -eq 1) { 'applies' } else { 'apply' }) to them, so directory synchronization can be blocked." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence ([pscustomobject]@{ notExcluded = $evidence; policies = @(Get-CAInvPolicyEvidence $affectedPolicies) }) -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        $holderRows = @($holders | Sort-Object principalName | ForEach-Object { [pscustomobject]@{ Account = $(if ($_.principalName) { $_.principalName } else { $_.principalId }); Result = 'Excluded or not included' } } | Sort-Object Account -Unique)
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $holderRows.Count 'synchronization account') $(if ($holderRows.Count -eq 1) { 'is' } else { 'are' }) excluded from, or not included in, every policy that is on and targets apps." -Table $holderRows -Evidence ([pscustomobject]@{ holders = $holders; policies = @(Get-CAInvPolicyEvidence @($policies | Where-Object { $_.state -eq 'enabled' })) }) -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Sync-account exclusion data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'RoleManagement.Read.Directory', 'Group.Read.All') }
}
