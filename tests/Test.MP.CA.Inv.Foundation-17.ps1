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
        $covering = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'MicrosoftAdminPortals') -and
            (Test-CAInvPolicyRequiresMfa -Policy $_)
        })
        # The Microsoft-managed policy covers all 14 roles; together the enabled policies must as well.
        $uncovered = @(Get-CAInvUncoveredRoles -Policies $covering -RoleTemplateIds @($roleMap.Keys))
        if ($uncovered.Count -gt 0) {
            $rows = @($uncovered | ForEach-Object { [pscustomobject]@{ 'Admin role without coverage' = $roleMap[$_] } } | Sort-Object 'Admin role without coverage')
            return Complete-CAInvTest -Passed $false -Summary "$($uncovered.Count) of $(Format-CAInvCount $roleMap.Count 'admin role') $(if ($uncovered.Count -eq 1) { 'is' } else { 'are' }) not covered by an enabled policy that requires MFA or an authentication strength for Microsoft Admin Portals, so $(if ($uncovered.Count -eq 1) { 'it is' } else { 'they are' }) not protected by your own MFA policy there. A Microsoft-managed policy in report-only does not count." -Table $rows -Expected 'Every one of these admin roles is covered by an enabled policy that targets Microsoft Admin Portals (or All resources) and requires MFA or an authentication strength as its only grant control.' -Evidence $covering
        }
        # An all-users policy covers every role, but not the admins it excludes; this check measures admins only.
        $exclusions = Get-CAInvExclusionCoverage -Policies $covering -AdminRoleIds @($roleMap.Keys)
        if ($exclusions.Verdict -ne 'Passed') {
            return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Not every admin has to use MFA for Microsoft Admin Portals.' -AffectedObjects $covering
        }
        $rows = if ($exclusions.Rows.Count -gt 0) { $exclusions.Rows } else { @($covering | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $roleMap.Count 'admin role') $(if ($roleMap.Count -eq 1) { 'is' } else { 'are' }) covered by $(Format-CAInvCount $covering.Count 'enabled policy' 'enabled policies') that $(if ($covering.Count -eq 1) { 'requires' } else { 'require' }) MFA or an authentication strength for Microsoft Admin Portals.$($exclusions.Note)" -Table $rows -AffectedObjects $covering -AffectedObjectType ConditionalAccess -Evidence $covering
    }
    catch { Complete-CAInvTest -Investigate -Summary "Admin portal MFA could not be assessed: $($_.Exception.Message)" }
}
