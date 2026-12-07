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
            if ($group.Count -ne 1) { throw "Protection state unavailable for group $id." }
            # Graph returns null for most groups: isAssignableToRole defaults to false and can only be set to true when
            # the group is created, so anything but true means the group is not role-assignable.
            $group[0]
        })
        $deletedRows = @()
        if ($missing.Count -gt 0) {
            $names = Resolve-CAInvName -Id @($missing) -Max 50
            $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Protection = 'Group no longer exists'; 'Dynamic rule' = ''; 'Synced from on-premises' = '' } })
        }
        $deletedNote = if ($missing.Count -gt 0) { " $(Format-CAInvCount $missing.Count 'other referenced group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." } else { '' }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') used by enabled policies no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }), so their protection cannot be checked. MP.CA.Inv.Foundation-05 reports them." -Table $deletedRows
        }
        $open = @($evidence | Where-Object { $_.isAssignableToRole -ne $true })
        if ($open.Count -gt 0) {
            $rows = @(@($open | Sort-Object displayName | ForEach-Object {
                [pscustomobject]@{ Group = $_.displayName; Protection = 'Not role-assignable'; 'Dynamic rule' = [bool]$_.membershipRule; 'Synced from on-premises' = ($_.onPremisesSyncEnabled -eq $true) }
            }) + $deletedRows)
            $summary = "$($open.Count) of $(Format-CAInvCount $evidence.Count 'group') used by enabled policies $(if ($open.Count -eq 1) { 'is' } else { 'are' }) not role-assignable, so a regular group owner can change who the policy applies to or excludes.$deletedNote"
            return Complete-CAInvTest -Investigate -Summary $summary -Table $rows -Expected 'Groups that decide who a policy applies to are role-assignable, or protected in another way, such as restricted ownership or a restricted management administrative unit.' -AffectedObjects $open -AffectedObjectType Groups -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $evidence.Count 'group') used by enabled policies $(if ($evidence.Count -eq 1) { 'is' } else { 'are' }) role-assignable.$deletedNote" -Table $deletedRows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA group protection data unavailable: $($_.Exception.Message)" }
}
