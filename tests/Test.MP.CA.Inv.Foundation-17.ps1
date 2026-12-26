function Test-MpCAInvFoundation17 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-17',Title='MFA for Microsoft Admin Portals',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='T1078.004',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-old-require-mfa-admin-portals',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $roleIds = (Read-CAInvConfig -Name 'admin-roles').phishingResistantRoleTemplateIds.ids
        $roleMap = [ordered]@{}
        foreach ($property in @($roleIds.PSObject.Properties)) { $roleMap[[string]$property.Value] = [string]$property.Name }
        # Microsoft-managed policies start in report-only and do not count until they are enabled.
        $matching = @($policies | Where-Object {
            (Test-CAInvPolicyRequiresMfa -Policy $_) -and
            (Test-CAInvPolicyReachesGroup -Policy $_ -Group 'MicrosoftAdminPortals' -OrFilter)
        })
        $requiring = @($matching | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) does not count.
        # Which users a policy targets does not matter: every active holder of these roles must end up covered.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        # Whoever a policy blocks at every sign-in cannot get in without MFA: a block wins from every other policy (Microsoft Learn).
        $blocking = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyBlocks -Policy $_) -and @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 -and
            (Test-CAInvPolicyReachesGroup -Policy $_ -Group 'MicrosoftAdminPortals' -OrFilter)
        })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying -and (Test-CAInvPolicyReachesGroup -Policy $_ -Group 'MicrosoftAdminPortals') })
        # A policy can leave out one app of the group, also through Office 365, so every app has to be in a policy.
        $counted = @($qualifying) + @($blocking)
        $reach = Get-CAInvApplicationGroupReach -Policies $counted -Group 'MicrosoftAdminPortals'
        # Report-only and off policies that would count once on: only shown, never counted.
        $notOnReach = Get-CAInvApplicationGroupReach -Policies @($matching | Where-Object { $_ -notin $requiring -and @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 }) -Group 'MicrosoftAdminPortals'
        $notOn = @($notOnReach.Whole)
        $ready = @($notOn | Where-Object { $_ -notin $notOnReach.Unsure })
        $policyRows = @(Get-CAInvCountedPolicyRow -Counted $counted -Narrowed $narrowed -Ready $notOn -Application 'MicrosoftAdminPortals' -Reach $reach)
        foreach ($row in $policyRows) { if ($row.Counted -eq 'Yes' -and $row.Policy -in @($blocking.displayName) -and $row.Policy -notin @($qualifying.displayName)) { $row.Counted = 'Yes, it blocks' } }
        $expected = 'Every enabled holder of the admin roles falls under a policy that is on, applies to every sign-in and requires MFA for Microsoft Admin Portals. Emergency and Directory Synchronization Accounts may be left out.'
        $settings = [ordered]@{
            'Users' = "**Directory roles**: $($roleMap.Values -join ', '); exclude your emergency accounts"
            'Target resources' = '**Microsoft Admin Portals**'
            'Conditions' = 'None'
            'Grant' = '**Require multifactor authentication**, or better the phishing-resistant authentication strength'
        }
        $link = [ordered]@{ 'Require MFA for administrators accessing Microsoft admin portals' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-old-require-mfa-admin-portals' }
        $goal = 'create a policy that requires MFA for Microsoft Admin Portals, for the admin roles.'
        $weak = Get-CAInvWeakStrengthNote -Policies @($policies | Where-Object { (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyWeakStrength -Policy $_) -and (Test-CAInvPolicyReachesGroup -Policy $_ -Group 'MicrosoftAdminPortals') })
        # Without an MFA policy a block is enough when it leaves out nobody but the allowed accounts: a block wins from every other policy.
        $blocksAll = $qualifying.Count -eq 0 -and $blocking.Count -gt 0 -and $reach.Open.Count -eq 0 -and (Get-CAInvUserCoverage -Policies $reach.Whole -Slices $reach.Slices -Users (Get-CAInvRoleHolderUser -RoleMap $roleMap).Users).Verdict -ne 'Failed'
        if ($qualifying.Count -eq 0 -and -not $blocksAll -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires MFA for Microsoft Admin Portals' -Plural 'require MFA for Microsoft Admin Portals'
            $fix = Get-CAInvPolicyFix -Goal $goal -Settings $settings -Narrowed @($narrowed.displayName) -WatchOut 'Exclude your emergency accounts first.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on requires MFA for Microsoft Admin Portals at every sign-in.' -Table $finding.Rows -Fact ([ordered]@{ 'Why not counted' = $finding.Summary }) -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $narrowed) -Fix $fix
        }
        if ($qualifying.Count -eq 0 -and -not $blocksAll) {
            $fix = Get-CAInvPolicyFix -Goal $goal -Settings $settings -Ready @($ready.displayName) -WatchOut 'Exclude your emergency accounts first.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on requires MFA for Microsoft Admin Portals.' -PolicyTable $policyRows -Fact ([ordered]@{ 'Authentication strength' = $weak; 'Policies' = 'None that is on requires MFA for Microsoft Admin Portals. A Microsoft-managed policy in report-only does not count.' }) -Expected $expected -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix $fix
        }
        $newPolicy = Get-CAInvPolicyFix -Goal $goal -Settings $settings -WatchOut 'Exclude your emergency accounts first.' -Link $link
        if ($reach.Open.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "No policy that is on requires MFA for $($reach.Open -join ', '), which $(if ($reach.Open.Count -eq 1) { 'is' } else { 'are' }) part of Microsoft Admin Portals." -PolicyTable $policyRows -Fact ([ordered]@{ 'Authentication strength' = $weak }) -Expected $expected -AffectedObjects $counted -AffectedObjectType ConditionalAccess -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $counted) }) -Fix $newPolicy
        }
        $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
        $coverage = Get-CAInvUserCoverage -Policies $reach.Whole -Slices $reach.Slices -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
        $unreadText = if ($holders.Unread.Count -gt 0) { "The active holders of $(Format-CAInvCount $holders.Unread.Count 'admin role') could not be read, so it is not known whether they are covered: $($holders.Unread -join ', ')." } else { '' }
        if ($coverage.Verdict -ne 'Passed') {
            $facts = [ordered]@{}
            $roles = @($coverage.Uncovered | ForEach-Object { $holders.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            if ($roles.Count -gt 0) { $facts['Roles with uncovered holders'] = $roles -join ', ' }
            if ($unreadText) { $facts['Not read'] = $unreadText }
            if ($weak) { $facts['Authentication strength'] = $weak }
            if ($coverage.Verdict -eq 'Skipped' -and $coverage.Total -eq 0 -and $unreadText) {
                return Complete-CAInvTest -Skipped -Summary "Not measured: the active holders of $(Format-CAInvCount $holders.Unread.Count 'admin role') could not be read." -PolicyTable $policyRows -Fact $facts -Evidence ([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $counted); unreadRoles = @($holders.Unread) }) -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
            }
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every admin has to use MFA for Microsoft Admin Portals.' -Expected $expected -AffectedObjects $counted -CountedPolicy $reach.Whole -PolicyTable $policyRows -Fact $facts -Link $link -Fix $(if ($reach.Whole.Count -eq 0) { $newPolicy })
        }
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $counted); users = @($coverage.Evidence); unreadRoles = @($holders.Unread) })
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Every admin that could be read has to use MFA$(if ($blocking.Count -gt 0) { ' or is blocked' }), but $(Format-CAInvCount $holders.Unread.Count 'admin role') could not be read." -PolicyTable $policyRows -Table $coverage.ShortRows -Fact ([ordered]@{ 'Not read' = $unreadText }) -AffectedObjects $counted -AffectedObjectType ConditionalAccess -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
        }
        # Passed may not rest on a policy that only an application filter keeps on these portals.
        $filtered = @($reach.Unsure)
        $sure = if ($filtered.Count -gt 0) { Get-CAInvApplicationGroupReach -Policies $counted -Group 'MicrosoftAdminPortals' -Sure }
        if ($filtered.Count -gt 0 -and ($sure.Open.Count -gt 0 -or (Get-CAInvUserCoverage -Policies $sure.Whole -Slices $sure.Slices -Users $holders.Users -Roles $holders.Roles).Verdict -ne 'Passed')) {
            return Complete-CAInvAppFilterReview -Policy $filtered -Lead 'Every admin needs MFA or an authentication strength for Microsoft Admin Portals' -Resource 'every app of Microsoft Admin Portals' -PolicyTable $policyRows -Table $coverage.ShortRows -Expected $expected -Evidence $raw -Link $link
        }
        $left = if ($coverage.Allowed.Count -gt 0) { "; $($coverage.Allowed.Count) $(if ($coverage.Allowed.Count -eq 1) { 'is' } else { 'are' }) left out as allowed" } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Every admin needs MFA or an authentication strength for Microsoft Admin Portals$(if ($blocking.Count -gt 0) { ', or is blocked' })$left." -PolicyTable $policyRows -Table $coverage.ShortRows -Fact ([ordered]@{ 'Admin roles judged' = "$($roleMap.Count)"; 'Counted' = $coverage.Count; 'Left out' = $coverage.Note.Replace(" $($coverage.Count)", '').Trim() }) -AffectedObjects $counted -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Admin portal MFA could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
