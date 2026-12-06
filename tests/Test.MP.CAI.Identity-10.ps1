function Test-MpCaiIdentity10 {
    [MaesterTest(Id='MP.CAI.Identity-10',Title='Privileged user in an exclusion group',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $ids = @(@(foreach ($policy in $policies) {
            if ($policy.state -eq 'enabled') { Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() }
        }) | Where-Object { $_ } | Select-Object -Unique)
        if ($ids.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No enabled CA policies exclude groups.' }
        $privileged = @(Read-CaiIdentityRole -IncludeEligible)
        $members = Read-CaiIdentityMembership -GroupIds $ids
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
        if ($exposed.Count -gt 0) { return Complete-CaiTest -Investigate -Summary 'Privileged principals, including PIM-eligible and currently activated principals, occur transitively in enabled-policy exclusion groups. Confirm each exception is legitimate.' -Evidence $exposed }
        Complete-CaiTest -Passed $true -Summary 'No active or eligible privileged principal was found among the successfully read transitive members of enabled-policy exclusion groups.' -Evidence $ids
    }
    catch { Complete-CaiTest -Investigate -Summary "Privileged exclusion cross-check incomplete: $($_.Exception.Message)" }
}
