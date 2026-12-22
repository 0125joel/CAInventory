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
        # A group that could not be read never hides one that is proven to be open.
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($id in $ids) {
            try {
                $group = @(Read-CAInvGraph -Uri "groups/$id`?`$select=id,displayName,isAssignableToRole,isManagementRestricted,visibility,membershipRule,onPremisesSyncEnabled" -ApiVersion v1.0)
            }
            catch {
                if (Test-CAInvGraphNotFound $_) { $missing.Add($id); continue }
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
                continue
            }
            if ($group.Count -ne 1) { $unread.Add("Protection state unavailable for group $id."); continue }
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
        if ($evidence.Count -eq 0 -and $unread.Count -gt 0) { throw $unread[0] }
        if ($evidence.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') used by enabled policies no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }), so their protection cannot be checked. MP.CA.Inv.Foundation-05 reports them." -Table $deletedRows
        }
        # In a restricted management administrative unit an owner cannot manage the group, but users can still join a public one.
        $open = @($evidence | Where-Object { $_.isAssignableToRole -ne $true -and -not ((Get-CAInvProperty $_ 'isManagementRestricted') -eq $true -and (Get-CAInvProperty $_ 'visibility' '') -ne 'Public') })
        if ($open.Count -gt 0) {
            $public = @($open | Where-Object { (Get-CAInvProperty $_ 'isManagementRestricted') -eq $true })
            $bare = @($open | Where-Object { $_ -notin $public })
            $rows = @(@($open | Sort-Object displayName | ForEach-Object {
                [pscustomobject]@{ Group = $_.displayName; Protection = $(if ($_ -in $public) { 'Restricted unit, but public' } else { 'None' }); 'Dynamic rule' = [bool]$_.membershipRule; 'Synced from on-premises' = ($_.onPremisesSyncEnabled -eq $true) }
            }) + $deletedRows)
            $reasons = @(
                if ($bare.Count -gt 0) { "$($bare.Count) of $(Format-CAInvCount $evidence.Count 'group') used by enabled policies $(if ($bare.Count -eq 1) { 'is' } else { 'are' }) not role-assignable and not in a restricted management administrative unit, so people without a privileged role can change who the policy applies to or excludes." }
                if ($public.Count -gt 0) { "$($public.Count) of $(Format-CAInvCount $evidence.Count 'group') used by enabled policies $(if ($public.Count -eq 1) { 'is' } else { 'are' }) in a restricted management administrative unit but public, so users can still join $(if ($public.Count -eq 1) { 'it' } else { 'them' }) themselves." }
            )
            $summary = "$($reasons -join ' ')$deletedNote$(Format-CAInvUnreadNote -Reasons $unread -Singular 'group')"
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every group that decides who a policy applies to is role-assignable, or in a restricted management administrative unit and not public.' -AffectedObjects $open -AffectedObjectType Groups -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $evidence.Count 'group') used by enabled policies $(if ($evidence.Count -eq 1) { 'is' } else { 'are' }) role-assignable or in a restricted management administrative unit.$deletedNote" -Table $deletedRows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA group protection data unavailable: $($_.Exception.Message)" }
}
