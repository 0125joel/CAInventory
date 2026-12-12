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
        $requiring = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'MicrosoftAdminPortals') -and
            (Test-CAInvPolicyRequiresMfa -Policy $_)
        })
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) does not count.
        # Which users a policy targets does not matter: every active holder of these roles must end up covered.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        $expected = 'Every enabled user who actively holds one of these admin roles is included, and not excluded, by an enabled policy that targets Microsoft Admin Portals (or All resources), sets no risk, location, platform, client app, device filter or authentication flow condition, and requires MFA or an authentication strength as its only grant control. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires MFA for Microsoft Admin Portals' -Plural 'require MFA for Microsoft Admin Portals'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy requires MFA for Microsoft Admin Portals at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($qualifying.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No enabled policy requires MFA or an authentication strength for Microsoft Admin Portals. A Microsoft-managed policy in report-only does not count.' -Expected $expected
        }
        $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
        $unreadText = if ($holders.Unread.Count -gt 0) { " The active holders of $(Format-CAInvCount $holders.Unread.Count 'admin role') could not be read, so it is not known whether they are covered: $($holders.Unread -join ', ')." } else { '' }
        if ($coverage.Verdict -ne 'Passed') {
            $roles = @($coverage.Uncovered | ForEach-Object { $holders.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            $roleText = if ($roles.Count -gt 0) { " Roles with uncovered holders: $($roles -join ', ')." } else { '' }
            $coverage.Summary = "$($coverage.Summary)$roleText$unreadText"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every admin has to use MFA for Microsoft Admin Portals.' -Expected $expected -AffectedObjects $qualifying
        }
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Every admin that could be read has to use MFA for Microsoft Admin Portals.$unreadText" -Table $coverage.Rows -Expected 'The active role assignments can be read (roleManagement/directory/roleAssignmentScheduleInstances, permission RoleManagement.Read.Directory).' -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
        }
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
        Complete-CAInvTest -Passed $true -Summary "Every active holder of the $(Format-CAInvCount $roleMap.Count 'admin role') has to use MFA or an authentication strength for Microsoft Admin Portals, through $(Format-CAInvCount $qualifying.Count 'enabled policy' 'enabled policies').$($coverage.Note)" -Table $rows -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
    }
    catch { Complete-CAInvTest -Investigate -Summary "Admin portal MFA could not be assessed: $($_.Exception.Message)" }
}
