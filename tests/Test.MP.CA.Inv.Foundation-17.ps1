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
            (Test-CAInvPolicyModernClients -Policy $_) -and
            ((Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'MicrosoftAdminPortals') -or (Test-CAInvPolicyMayIncludeApplication -Policy $_ -Application 'MicrosoftAdminPortals')) -and
            (Test-CAInvPolicyRequiresMfa -Policy $_)
        })
        $requiring = @($matching | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) does not count.
        # Which users a policy targets does not matter: every active holder of these roles must end up covered.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying -and (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'MicrosoftAdminPortals') })
        # Report-only and off policies that would count once on: only shown, never counted.
        $notOn = @($matching | Where-Object { $_ -notin $requiring -and @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $ready = @($notOn | Where-Object { -not (Test-CAInvPolicyMayIncludeApplication -Policy $_ -Application 'MicrosoftAdminPortals') })
        $policyRows = @(Get-CAInvCountedPolicyRow -Counted $qualifying -Narrowed $narrowed -Ready $notOn -Application 'MicrosoftAdminPortals')
        $expected = 'Every enabled holder of the admin roles falls under a policy that is on, applies to every sign-in and requires MFA for Microsoft Admin Portals. Emergency and Directory Synchronization Accounts may be left out.'
        $settings = [ordered]@{
            'Users' = "**Directory roles**: $($roleMap.Values -join ', '); exclude your emergency accounts"
            'Target resources' = '**Microsoft Admin Portals**'
            'Conditions' = 'None'
            'Grant' = '**Require multifactor authentication**, or better the phishing-resistant authentication strength'
        }
        $link = [ordered]@{ 'Require MFA for administrators accessing Microsoft admin portals' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-old-require-mfa-admin-portals' }
        $goal = 'create a policy that requires MFA for Microsoft Admin Portals, for the admin roles.'
        $weak = Get-CAInvWeakStrengthNote -Policies @($policies | Where-Object { (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'MicrosoftAdminPortals') })
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires MFA for Microsoft Admin Portals' -Plural 'require MFA for Microsoft Admin Portals'
            $fix = Get-CAInvPolicyFix -Goal $goal -Settings $settings -Narrowed @($narrowed.displayName) -WatchOut 'Exclude your emergency accounts first.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on requires MFA for Microsoft Admin Portals at every sign-in.' -Table $finding.Rows -Fact ([ordered]@{ 'Why not counted' = $finding.Summary }) -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $narrowed) -Fix $fix
        }
        if ($qualifying.Count -eq 0) {
            $fix = Get-CAInvPolicyFix -Goal $goal -Settings $settings -Ready @($ready.displayName) -WatchOut 'Exclude your emergency accounts first.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'No policy that is on requires MFA for Microsoft Admin Portals.' -PolicyTable $policyRows -Fact ([ordered]@{ 'Authentication strength' = $weak; 'Policies' = 'None that is on. A Microsoft-managed policy in report-only does not count.' }) -Expected $expected -Evidence @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $policies) }) -Fix $fix
        }
        $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
        $unreadText = if ($holders.Unread.Count -gt 0) { "The active holders of $(Format-CAInvCount $holders.Unread.Count 'admin role') could not be read, so it is not known whether they are covered: $($holders.Unread -join ', ')." } else { '' }
        if ($coverage.Verdict -ne 'Passed') {
            $facts = [ordered]@{}
            $roles = @($coverage.Uncovered | ForEach-Object { $holders.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            if ($roles.Count -gt 0) { $facts['Roles with uncovered holders'] = $roles -join ', ' }
            if ($unreadText) { $facts['Not read'] = $unreadText }
            if ($weak) { $facts['Authentication strength'] = $weak }
            if ($coverage.Verdict -eq 'Skipped' -and $coverage.Total -eq 0 -and $unreadText) {
                return Complete-CAInvTest -Skipped -Summary "Not measured: the active holders of $(Format-CAInvCount $holders.Unread.Count 'admin role') could not be read." -PolicyTable $policyRows -Fact $facts -Evidence ([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $qualifying); unreadRoles = @($holders.Unread) }) -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
            }
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every admin has to use MFA for Microsoft Admin Portals.' -Expected $expected -AffectedObjects $qualifying -PolicyTable $policyRows -Fact $facts -Link $link
        }
        $raw = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence $qualifying); users = @($coverage.Evidence); unreadRoles = @($holders.Unread) })
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Every admin that could be read has to use MFA, but $(Format-CAInvCount $holders.Unread.Count 'admin role') could not be read." -PolicyTable $policyRows -Table $coverage.ShortRows -Fact ([ordered]@{ 'Not read' = $unreadText }) -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory')
        }
        # Passed may not rest on a policy that only an application filter keeps on these portals.
        $filtered = @($qualifying | Where-Object { Test-CAInvPolicyMayIncludeApplication -Policy $_ -Application 'MicrosoftAdminPortals' })
        $plain = @($qualifying | Where-Object { $_ -notin $filtered })
        if ($filtered.Count -gt 0 -and ($plain.Count -eq 0 -or (Get-CAInvUserCoverage -Policies $plain -Users $holders.Users -Roles $holders.Roles).Verdict -ne 'Passed')) {
            return Complete-CAInvAppFilterReview -Policy $filtered -Lead 'Every admin needs MFA or an authentication strength for Microsoft Admin Portals' -Resource 'every app of Microsoft Admin Portals' -PolicyTable $policyRows -Table $coverage.ShortRows -Expected $expected -Evidence $raw -Link $link
        }
        $left = if ($coverage.Allowed.Count -gt 0) { "; $($coverage.Allowed.Count) $(if ($coverage.Allowed.Count -eq 1) { 'is' } else { 'are' }) left out as allowed" } else { '' }
        Complete-CAInvTest -Passed $true -Summary "Every admin needs MFA or an authentication strength for Microsoft Admin Portals$left." -PolicyTable $policyRows -Table $coverage.ShortRows -Fact ([ordered]@{ 'Admin roles judged' = "$($roleMap.Count)"; 'Counted' = $coverage.Count; 'Left out' = $coverage.Note.Replace(" $($coverage.Count)", '').Trim() }) -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Admin portal MFA could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
