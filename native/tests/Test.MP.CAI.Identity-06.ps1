function Test-MpCaiIdentity06 {
    [MaesterTest(Id='MP.CAI.Identity-06',Title='CA exclusion group without an owner',Severity='High',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $groupIds = @(@(foreach ($policy in $policies) {
            if ($policy.state -eq 'enabled') { Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @() }
        }) | Where-Object { $_ } | Select-Object -Unique)
        if ($groupIds.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No groups are excluded from enabled CA policies.' }
        $evidence = @(foreach ($id in $groupIds) {
            $group = @(Read-CaiGraph -Uri "groups/$id`?`$select=id,displayName" -ApiVersion v1.0)
            if ($group.Count -ne 1) { throw "Excluded group $id did not resolve." }
            $owners = @(Read-CaiGraph -Uri "groups/$id/owners?`$select=id" -ApiVersion v1.0)
            [pscustomobject]@{ Id=$id; Name=$group[0].displayName; OwnerCount=$owners.Count }
        })
        Complete-CaiTest -Passed (@($evidence | Where-Object OwnerCount -eq 0).Count -eq 0) -Summary 'Checked ownership of every distinct group excluded from an enabled CA policy.' -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "CA exclusion-group ownership incomplete: $($_.Exception.Message)" }
}
