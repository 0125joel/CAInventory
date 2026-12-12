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
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) neither covers nor compensates.
        $covering = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $covering -and (Test-CAInvPolicyIncludesRoles -Policy $_ -RoleTemplateIds @($roleMap.Keys) -Any) })
        if ($covering.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires admins to use MFA for Microsoft Admin Portals' -Plural 'require admins to use MFA for Microsoft Admin Portals'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy requires MFA for Microsoft Admin Portals for the admin roles at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected 'Every one of these admin roles is covered by an enabled policy that targets Microsoft Admin Portals (or All resources), sets no risk, location, platform, client app, device filter or authentication flow condition, and requires MFA or an authentication strength as its only grant control.' -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        # The Microsoft-managed policy covers all 14 roles; together the enabled policies must as well.
        $gaps = @(Get-CAInvUncoveredRoles -Policies $covering -RoleTemplateIds @($roleMap.Keys))
        $uncovered = @($gaps | Where-Object { -not $_.ReadError -and @($_.HolderIds).Count -eq 0 } | ForEach-Object RoleId)
        if ($uncovered.Count -gt 0) {
            $rows = @($uncovered | ForEach-Object { [pscustomobject]@{ 'Admin role without coverage' = $roleMap[$_] } } | Sort-Object 'Admin role without coverage')
            return Complete-CAInvTest -Passed $false -Summary "$($uncovered.Count) of $(Format-CAInvCount $roleMap.Count 'admin role') $(if ($uncovered.Count -eq 1) { 'is' } else { 'are' }) not covered by an enabled policy that requires MFA or an authentication strength for Microsoft Admin Portals, so $(if ($uncovered.Count -eq 1) { 'it is' } else { 'they are' }) not protected by your own MFA policy there. A Microsoft-managed policy in report-only does not count." -Table $rows -Expected 'Every one of these admin roles is covered by an enabled policy that targets Microsoft Admin Portals (or All resources) and requires MFA or an authentication strength as its only grant control.' -Evidence $covering
        }
        # A policy that covers a role does not cover the holders who actively hold a role it excludes.
        $holderGap = Get-CAInvRoleHolderGap -Gaps $gaps -RoleMap $roleMap
        if ($holderGap.Rows.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "Not every admin has to use MFA for Microsoft Admin Portals. Each enabled policy that covers $(if ($holderGap.Rows.Count -eq 1) { 'this role' } else { 'these roles' }) there excludes another role that some of $(if ($holderGap.Rows.Count -eq 1) { 'its' } else { 'their' }) holders actively hold: $($holderGap.Text)." -Table $holderGap.Rows -Expected 'Every active holder of these admin roles is covered by an enabled policy that targets Microsoft Admin Portals (or All resources), requires MFA or an authentication strength, and does not exclude a role the holder actively holds.' -AffectedObjects $covering -AffectedObjectType ConditionalAccess -Evidence $covering
        }
        # An all-users policy covers every role, but not the admins it excludes; this check measures admins only.
        $exclusions = Get-CAInvExclusionCoverage -Policies $covering -AdminRoleIds @($roleMap.Keys)
        if ($exclusions.Verdict -ne 'Passed') {
            return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Not every admin has to use MFA for Microsoft Admin Portals.' -AffectedObjects $covering
        }
        if ($holderGap.Unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Every enabled policy that covers $(Format-CAInvCount $holderGap.Unread.Count 'admin role') for Microsoft Admin Portals also excludes other roles, and the active holders could not be read, so it is not known whether every admin is covered: $($holderGap.Unread -join ', ')." -Expected 'The active role assignments can be read (roleManagement/directory/roleAssignmentScheduleInstances, permission RoleManagement.Read.Directory).' -AffectedObjects $covering -AffectedObjectType ConditionalAccess -Evidence $covering
        }
        $rows = if ($exclusions.Rows.Count -gt 0) { $exclusions.Rows } else { @($covering | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $roleMap.Count 'admin role') $(if ($roleMap.Count -eq 1) { 'is' } else { 'are' }) covered by $(Format-CAInvCount $covering.Count 'enabled policy' 'enabled policies') that $(if ($covering.Count -eq 1) { 'requires' } else { 'require' }) MFA or an authentication strength for Microsoft Admin Portals.$($exclusions.Note)" -Table $rows -AffectedObjects $covering -AffectedObjectType ConditionalAccess -Evidence $covering
    }
    catch { Complete-CAInvTest -Investigate -Summary "Admin portal MFA could not be assessed: $($_.Exception.Message)" }
}
