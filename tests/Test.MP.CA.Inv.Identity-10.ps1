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
        # Emergency accounts and the directory synchronization account belong outside these policies.
        $privileged = @(Read-CAInvIdentityRole -IncludeEligible)
        $emergency = @(Read-CAInvEmergencyAccount | ForEach-Object { [string]$_.id })
        $sync = @($privileged | Where-Object { $_.roleTemplate -eq 'd29b2b05-8046-44ba-8758-1e26182fcf32' } | ForEach-Object { [string]$_.principalId })
        $candidates = if ($emergency.Count -eq 0) { @(Get-CAInvPermanentGlobalAdminId -Roles $privileged -UsersOnly) } else { @() }
        $missing = @()
        $members = Read-CAInvIdentityMembership -GroupIds $ids -MissingGroupIds ([ref]$missing)
        $names = @{}
        if ($missing.Count -gt 0) { $names = Resolve-CAInvName -Id @($missing) -Max 50 }
        $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Status = 'Group no longer exists' } })
        $deletedNote = if ($missing.Count -gt 0) { " $(Format-CAInvCount $missing.Count 'other excluded group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." } else { '' }
        if ($missing.Count -eq $ids.Count) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') excluded from enabled policies no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }), so their members cannot be checked. MP.CA.Inv.Foundation-05 reports them." -Table $deletedRows
        }
        $found = @(foreach ($id in $ids) {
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
        $exposed = @($found | Where-Object { [string]$_.Principal -notin $emergency -and [string]$_.Principal -notin $sync })
        $allowed = @($found | Where-Object { $_ -notin $exposed } | ForEach-Object { [string]$_.Principal } | Select-Object -Unique).Count
        $allowedNote = if ($allowed -gt 0) { " $(Format-CAInvCount $allowed 'excluded account') $(if ($allowed -eq 1) { 'is' } else { 'are' }) allowed: emergency accounts or Directory Synchronization Accounts." } else { '' }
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
            # An account that nobody named can only be an emergency account when it is a permanent Global Administrator.
            if (@($exposed | Where-Object { [string]$_.Principal -notin $candidates }).Count -eq 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary "$summary $(if ($accountCount -eq 1) { 'It is a permanent Global Administrator' } else { 'All are permanent Global Administrators' }), and no emergency accounts are configured, so it cannot be told whether $(if ($accountCount -eq 1) { 'it is' } else { 'they are' }) meant to be excluded. Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn." -Table $rows -Evidence $exposed
            }
            return Complete-CAInvTest -Passed $false -Summary "$summary$allowedNote" -Table $rows -Expected 'Only emergency accounts and Directory Synchronization Accounts with an admin role are in a group that a policy excludes.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $exposed
        }
        $checked = @($ids | Where-Object { $_ -notin $missing })
        $rows = @(@($checked | ForEach-Object { [pscustomobject]@{ Group = ([string]$groupNames[[string]$_]) -replace ' \(deleted\)$', ''; Status = if (@($found | Where-Object ExclusionGroup -eq $_).Count -gt 0) { 'Only allowed admin accounts' } else { 'No admin role holders' } } } | Sort-Object Group) + $deletedRows)
        Complete-CAInvTest -Passed $true -Summary "No account with an admin role (active or eligible) is a member of the $(Format-CAInvCount $checked.Count 'group') excluded from enabled policies$(if ($allowed -gt 0) { ', other than accounts that belong there' }).$allowedNote$deletedNote" -Table $rows -Evidence $checked
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged exclusion cross-check incomplete: $($_.Exception.Message)" }
}
