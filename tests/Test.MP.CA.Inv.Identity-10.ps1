function Test-MpCAInvIdentity10 {
    [MaesterTest(Id='MP.CA.Inv.Identity-10',Title='Privileged user in an exclusion group',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $ids = @(@(foreach ($policy in $policies) {
            if ($policy.state -eq 'enabled') { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() }
        }) | Where-Object { $_ } | Select-Object -Unique)
        if ($ids.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No enabled CA policies exclude groups.' }
        $privileged = @(Read-CAInvIdentityRole -IncludeEligible)
        $missing = @()
        $members = Read-CAInvIdentityMembership -GroupIds $ids -MissingGroupIds ([ref]$missing)
        $names = @{}
        if ($missing.Count -gt 0) { $names = Resolve-CAInvName -Id @($missing) -Max 50 }
        $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Status = 'Group no longer exists' } })
        $deletedNote = if ($missing.Count -gt 0) { " $(Format-CAInvCount $missing.Count 'other excluded group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." } else { '' }
        if ($missing.Count -eq $ids.Count) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') excluded from enabled policies no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }), so their members cannot be checked. MP.CA.Inv.Foundation-05 reports them." -Table $deletedRows
        }
        $exposed = @(foreach ($id in $ids) {
            $memberSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($memberId in @($members[$id])) {
                if ($null -ne $memberId) { [void]$memberSet.Add([string]$memberId) }
            }
            if ($memberSet.Count -eq 0) { continue }
            foreach ($role in $privileged) {
                if ($null -ne $role.principalId -and $memberSet.Contains([string]$role.principalId)) {
                    [pscustomobject]@{ ExclusionGroup=$id; Principal=$role.principalId; PrincipalName=$role.principalName; Role=$role.roleName; Assignment=$role.assignmentType; Ends=$role.endDateTime }
                }
            }
        })
        $groupNames = Resolve-CAInvName -Id @($ids | Where-Object { $_ -notin $missing }) -Max 50
        if ($exposed.Count -gt 0) {
            $rows = @($exposed | Sort-Object Role | ForEach-Object {
                [pscustomobject]@{
                    Account    = $(if ($_.PrincipalName) { $_.PrincipalName } else { $_.Principal })
                    Role       = $_.Role
                    Assignment = $(if ($_.Assignment -eq 'Assigned' -and -not $_.Ends) { 'Permanent' } elseif ($_.Assignment -eq 'Assigned') { 'Active until a set date' } else { [string]$_.Assignment })
                    'Member of excluded group' = ([string]$groupNames[[string]$_.ExclusionGroup]) -replace ' \(deleted\)$', ''
                }
            })
            $accountCount = @($exposed | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
            $groupCount = @($exposed | ForEach-Object { [string]$_.ExclusionGroup } | Select-Object -Unique).Count
            $affected = @($exposed | Sort-Object Principal -Unique | ForEach-Object { [pscustomobject]@{ id = $_.Principal; displayName = $(if ($_.PrincipalName) { $_.PrincipalName } else { $_.Principal }) } })
            $summary = "$(Format-CAInvCount $accountCount 'account') with an admin role (active or eligible) $(if ($accountCount -eq 1) { 'is' } else { 'are' }) a member of $(Format-CAInvCount $groupCount 'group') excluded from enabled policies, so $(if ($accountCount -eq 1) { 'it skips' } else { 'they skip' }) those policies.$deletedNote"
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'No account with an admin role is excluded from a policy by accident. Remove the account from the group, or confirm the exception is intended.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $exposed
        }
        $checked = @($ids | Where-Object { $_ -notin $missing })
        $rows = @(@($checked | ForEach-Object { [pscustomobject]@{ Group = ([string]$groupNames[[string]$_]) -replace ' \(deleted\)$', ''; Status = 'No admin role holders' } } | Sort-Object Group) + $deletedRows)
        Complete-CAInvTest -Passed $true -Summary "No account with an admin role (active or eligible) is a member of the $(Format-CAInvCount $checked.Count 'group') excluded from enabled policies.$deletedNote" -Table $rows -Evidence $checked
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged exclusion cross-check incomplete: $($_.Exception.Message)" }
}
