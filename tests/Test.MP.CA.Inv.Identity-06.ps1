function Test-MpCAInvIdentity06 {
    [MaesterTest(Id='MP.CA.Inv.Identity-06',Title='CA exclusion group without an owner',Product='entra',Feature='groups',Area='identity-lifecycle',ResourceType='Group',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $groupIds = @(@(foreach ($policy in $policies) {
            if ($policy.state -eq 'enabled') { Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() }
        }) | Where-Object { $_ } | Select-Object -Unique)
        if ($groupIds.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No groups are excluded from enabled CA policies.' }
        $missing = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($id in $groupIds) {
            try {
                $group = @(Read-CAInvGraph -Uri "groups/$id`?`$select=id,displayName" -ApiVersion v1.0)
            }
            catch {
                if (-not (Test-CAInvGraphNotFound $_)) { throw }
                $missing.Add($id)
                continue
            }
            if ($group.Count -ne 1) { throw "Excluded group $id did not resolve." }
            $owners = @(Read-CAInvGraph -Uri "groups/$id/owners?`$select=id" -ApiVersion v1.0)
            [pscustomobject]@{ Id=$id; Name=$group[0].displayName; OwnerCount=$owners.Count }
        })
        $note = if ($missing.Count -gt 0) { " $($missing.Count) excluded group(s) no longer exist and were not checked: $($missing -join ', ')." } else { '' }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "None of the excluded groups still exist, so ownership could not be assessed.$note Deleted references are reported by MP.CA.Inv.Foundation-05."
        }
        Complete-CAInvTest -Passed (@($evidence | Where-Object OwnerCount -eq 0).Count -eq 0) -Summary "Checked ownership of every existing distinct group excluded from an enabled CA policy.$note" -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA exclusion-group ownership incomplete: $($_.Exception.Message)" }
}
