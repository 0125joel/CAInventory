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
        $note = if ($missing.Count -gt 0) { " $($missing.Count) excluded group(s) no longer exist and were not checked: $($missing -join ', ')." } else { '' }
        if ($missing.Count -eq $ids.Count) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "None of the excluded groups still exist, so privileged membership could not be assessed.$note Deleted references are reported by MP.CA.Inv.Foundation-05."
        }
        $exposed = @(foreach ($id in $ids) {
            $memberSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($memberId in @($members[$id])) {
                if ($null -ne $memberId) { [void]$memberSet.Add([string]$memberId) }
            }
            if ($memberSet.Count -eq 0) { continue }
            foreach ($role in $privileged) {
                if ($null -ne $role.principalId -and $memberSet.Contains([string]$role.principalId)) {
                    [pscustomobject]@{ ExclusionGroup=$id; Principal=$role.principalId; Role=$role.roleName; Assignment=$role.assignmentType }
                }
            }
        })
        if ($exposed.Count -gt 0) { return Complete-CAInvTest -Investigate -Summary 'Privileged principals, including PIM-eligible and currently activated principals, occur transitively in enabled-policy exclusion groups. Confirm each exception is legitimate.' -Evidence $exposed }
        Complete-CAInvTest -Passed $true -Summary "No active or eligible privileged principal was found among the successfully read transitive members of enabled-policy exclusion groups.$note" -Evidence @($ids | Where-Object { $_ -notin $missing })
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged exclusion cross-check incomplete: $($_.Exception.Message)" }
}
