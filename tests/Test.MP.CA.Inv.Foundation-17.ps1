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
            (Test-CAInvPolicyEnabled -Policy $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application 'MicrosoftAdminPortals') -and
            (Test-CAInvPolicyRequiresMfa -Policy $_)
        })
        # The Microsoft-managed policy covers all 14 roles; together the enabled policies must as well.
        $uncovered = @(Get-CAInvUncoveredRoles -Policies $covering -RoleTemplateIds @($roleMap.Keys))
        if ($uncovered.Count -gt 0) {
            $names = @($uncovered | ForEach-Object { $roleMap[$_] })
            return Complete-CAInvTest -Passed $false -Summary "$($uncovered.Count) of $($roleMap.Count) admin roles are not covered by an enabled policy that requires MFA or an authentication strength, as its only grant control, for Microsoft Admin Portals (directly or through All resources): $($names -join ', '). A Microsoft-managed policy in report-only does not count." -Evidence $covering
        }
        Complete-CAInvTest -Passed $true -Summary "All $($roleMap.Count) admin roles are covered by $($covering.Count) enabled policies that require MFA or an authentication strength for Microsoft Admin Portals. Excluded accounts are not evaluated." -Evidence $covering
    }
    catch { Complete-CAInvTest -Investigate -Summary "Admin portal MFA could not be assessed: $($_.Exception.Message)" }
}
