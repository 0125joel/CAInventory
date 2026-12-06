function Test-MpCAInvIdentity08 {
    [MaesterTest(Id='MP.CA.Inv.Identity-08',Title='CA group is not protected against self-addition',Product='entra',Feature='groups',Area='access-control',ResourceType='Group',Severity='Medium',UserImpact='Medium',ImplementationCost='High',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $ids = @(@(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()
            Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()
        }) | Where-Object { $_ } | Select-Object -Unique)
        if ($ids.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No enabled CA policies reference user-scope groups.' }
        $missing = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($id in $ids) {
            try {
                $group = @(Read-CAInvGraph -Uri "groups/$id`?`$select=id,displayName,isAssignableToRole,membershipRule,onPremisesSyncEnabled" -ApiVersion v1.0)
            }
            catch {
                if (-not (Test-CAInvGraphNotFound $_)) { throw }
                $missing.Add($id)
                continue
            }
            if ($group.Count -ne 1 -or $null -eq $group[0].isAssignableToRole) { throw "Protection state unavailable for group $id." }
            $group[0]
        })
        $note = if ($missing.Count -gt 0) { " $($missing.Count) referenced group(s) no longer exist and were not checked: $($missing -join ', ')." } else { '' }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "None of the referenced groups still exist, so protection could not be assessed.$note Deleted references are reported by MP.CA.Inv.Foundation-05."
        }
        if (@($evidence | Where-Object { $_.isAssignableToRole -eq $false }).Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Review ordinary CA-group ownership and membership protection. Dynamic/synced groups cannot be role-assignable; this is a design judgment, not a requirement. Restricted ownership or a restricted management administrative unit may be appropriate alternatives.$note" -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "All existing groups referenced by enabled CA policies are role-assignable. This checks that protection property only, not every possible membership-management path.$note" -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA group protection data unavailable: $($_.Exception.Message)" }
}
