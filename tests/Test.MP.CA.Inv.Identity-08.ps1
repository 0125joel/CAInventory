function Test-MpCAInvIdentity08 {
    [MaesterTest(Id='MP.CA.Inv.Identity-08',Title='CA groups are protected against self-addition',Product='entra',Feature='groups',Area='access-control',ResourceType='Group',Severity='Medium',UserImpact='Medium',ImplementationCost='High',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'Group.Read.All'
    $link = [ordered]@{ 'Restricted management administrative units' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/admin-units-restricted-management'; 'Role-assignable groups' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-concept' }
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $ids = @(@(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeGroups' -Default @()
            Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGroups' -Default @()
        }) | Where-Object { $_ } | Select-Object -Unique)
        $enabledPolicies = @($policies | Where-Object { $_.state -eq 'enabled' })
        if ($ids.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No policy that is on includes or excludes a group.' -Evidence @(Get-CAInvPolicyEvidence $enabledPolicies) -Fix 'Nothing to fix: no policy that is on uses a group.' }
        # Learn: groupTypes makes a group dynamic. A group that was changed to assigned members can keep its old rule.
        function Test-Dynamic($Group) { @(Get-CAInvProperty $Group 'groupTypes' @()) -contains 'DynamicMembership' }
        $missing = [System.Collections.Generic.List[string]]::new()
        # A group that could not be read never hides one that is proven to be open.
        $unread = [System.Collections.Generic.List[string]]::new()
        function Read-GroupRow($Id) {
            try {
                $group = @(Read-CAInvGraph -Uri "groups/$Id`?`$select=id,displayName,isAssignableToRole,isManagementRestricted,visibility,groupTypes,membershipRule,onPremisesSyncEnabled" -ApiVersion v1.0)
            }
            catch {
                if (Test-CAInvGraphNotFound $_) { $missing.Add($Id); return $null }
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
                return $null
            }
            if ($group.Count -ne 1) { $unread.Add("Protection state unavailable for group $Id."); return $null }
            # Graph returns null for most groups: isAssignableToRole defaults to false and can only be set to true when
            # the group is created, so anything but true means the group is not role-assignable.
            $group[0]
        }
        $groups = @($ids | ForEach-Object { Read-GroupRow $_ } | Where-Object { $_ })
        # A group in a used group decides who the policy applies to too. A role-assignable group cannot hold a group.
        $directIds = @($groups | ForEach-Object { [string]$_.id })
        $parents = @{}
        foreach ($parent in @($groups | Where-Object { $_.isAssignableToRole -ne $true })) {
            try { $members = Read-CAInvIdentityMembership -GroupIds ([string]$parent.id) -WithType }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
                continue
            }
            foreach ($member in @($members[[string]$parent.id] | Where-Object { $_.type -match 'group$' })) {
                $memberId = [string]$member.id
                if (-not $parents.ContainsKey($memberId)) { $parents[$memberId] = [System.Collections.Generic.List[string]]::new() }
                $parents[$memberId].Add([string]$parent.id)
            }
        }
        $nested = @($parents.Keys | Where-Object { $_ -notin $directIds } | ForEach-Object { Read-GroupRow $_ } | Where-Object { $_ })
        $groups = @($groups + $nested)
        $byId = @{}
        foreach ($group in $groups) { $byId[[string]$group.id] = $group }
        function Get-GroupLabel($Group) {
            $id = [string]$Group.id
            $via = @($parents[$id] | Where-Object { $_ -in $directIds } | ForEach-Object { $byId[$_].displayName })
            if ($id -in $directIds -or $via.Count -eq 0) { return [string]$Group.displayName }
            "$($Group.displayName) (in $($via -join ', '))"
        }
        $nestedAny = @($groups | Where-Object { [string]$_.id -notin $directIds }).Count -gt 0
        $deletedRows = @()
        if ($missing.Count -gt 0) {
            $names = Resolve-CAInvName -Id @($missing) -Max 50
            $deletedRows = @($missing | ForEach-Object { [pscustomobject]@{ Group = ([string]$names[[string]$_]) -replace ' \(deleted\)$', ''; Protection = 'Group no longer exists'; 'Dynamic rule' = ''; 'Synced from on-premises' = '' } })
        }
        $facts = [ordered]@{}
        if ($missing.Count -gt 0) { $facts['Deleted groups'] = "$(Format-CAInvCount $missing.Count 'referenced group') no longer $(if ($missing.Count -eq 1) { 'exists' } else { 'exist' }) (see MP.CA.Inv.Foundation-05)." }
        if ($unread.Count -gt 0) { $facts['Not read'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'group').Trim() }
        $evidence = @([pscustomobject]@{ groups = $groups; policies = @(Get-CAInvPolicyEvidence $enabledPolicies) })
        if ($groups.Count -eq 0 -and $unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "CA group protection data unavailable: $($unread[0])" -Evidence $evidence -Fix (Get-CAInvReadFix -Permission $permission)
        }
        if ($groups.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Only deleted groups referenced' -Summary "All $(Format-CAInvCount $missing.Count 'group') in policies that are on no longer exist, so there is no group to judge." -Table $deletedRows -Evidence $evidence -Fix 'Nothing to fix here: there is no group to judge. `MP.CA.Inv.Foundation-05` reports the deleted groups.'
        }
        # In a restricted management administrative unit an owner cannot manage the group, but users can still join a public one.
        $open = @($groups | Where-Object { $_.isAssignableToRole -ne $true -and -not ((Get-CAInvProperty $_ 'isManagementRestricted') -eq $true -and (Get-CAInvProperty $_ 'visibility' '') -ne 'Public') })
        if ($open.Count -gt 0) {
            $public = @($open | Where-Object { (Get-CAInvProperty $_ 'isManagementRestricted') -eq $true })
            $bare = @($open | Where-Object { $_ -notin $public })
            $rows = @(@($open | Sort-Object displayName | ForEach-Object {
                [pscustomobject]@{ Group = (Get-GroupLabel $_); Protection = $(if ($_ -in $public) { 'Restricted unit, but public' } else { 'None' }); 'Dynamic rule' = (Test-Dynamic $_); 'Synced from on-premises' = ($_.onPremisesSyncEnabled -eq $true) }
            }) + $deletedRows)
            $openIds = @($open | ForEach-Object { [string]$_.id })
            $nameOf = @{}
            foreach ($group in $open) { $nameOf[[string]$group.id] = Get-GroupLabel $group }
            $using = [System.Collections.Generic.List[object]]::new()
            $policyRows = @(foreach ($policy in $enabledPolicies) {
                $uses = @(foreach ($side in @{ Path = 'includeGroups'; Text = 'Included' }, @{ Path = 'excludeGroups'; Text = 'Excluded' }) {
                    $sideIds = @(Get-CAInvProperty -InputObject $policy -Path "conditions.users.$($side.Path)" -Default @() | ForEach-Object { [string]$_ })
                    $hitIds = @($openIds | Where-Object { $id = $_; ($id -in $sideIds) -or (@($parents[$id]) | Where-Object { $_ -in $sideIds }) })
                    $hit = @($hitIds | ForEach-Object { $nameOf[$_] })
                    if ($hit.Count -gt 0) { [pscustomobject]@{ Side = $side.Text; Names = $hit -join ', ' } }
                })
                if ($uses.Count -eq 0) { continue }
                $using.Add($policy)
                $row = Get-CAInvPolicyRow -Policy $policy
                [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Includes open group' = [string](($uses | Where-Object Side -eq 'Included').Names); 'Excludes open group' = [string](($uses | Where-Object Side -eq 'Excluded').Names) }
            })
            $count = "of $(Format-CAInvCount $groups.Count 'group') in policies that are on$(if ($nestedAny) { ', or nested in one,' })"
            $summary = if ($bare.Count -eq 0) { "$($public.Count) $count $(if ($public.Count -eq 1) { 'is' } else { 'are' }) in a restricted management administrative unit but public, so users can still join $(if ($public.Count -eq 1) { 'it' } else { 'them' }) themselves." }
                else { "$($open.Count) $count $(if ($open.Count -eq 1) { 'is' } else { 'are' }) not protected, so people without a privileged role can change who the policy applies to or excludes." }
            if ($bare.Count -gt 0 -and $public.Count -gt 0) { $facts['Public groups'] = "$($public.Count) of them $(if ($public.Count -eq 1) { 'is' } else { 'are' }) in a restricted management administrative unit but public, so users can still join $(if ($public.Count -eq 1) { 'it' } else { 'them' }) themselves." }
            $steps = [System.Collections.Generic.List[string]]::new()
            if ($bare.Count -gt 0) {
                $steps.Add('Go to **Entra ID** > **Roles & admins** > **Admin units** and create a unit with **Restricted management administrative unit** set to **Yes**. You can set this only while creating the unit.')
                $steps.Add("Give a few administrators a role on the unit, then add $(Format-CAInvFixName @($bare | ForEach-Object { Get-GroupLabel $_ })) to it.")
                $steps.Add('Is a group a Microsoft 365, mail-enabled security or distribution group? A unit cannot hold it: make a new security group with the members and replace the old one in the policies.')
                $nestedBare = @($bare | Where-Object { [string]$_.id -notin $directIds }).Count -gt 0
                $steps.Add("Is a group role-based or in PIM for Groups? Then make a new role-assignable security group instead, add the members, and replace the old group with the new one in the policies$(if ($nestedBare) { ', or in the group it is nested in' } else { ' in the table' }).")
            }
            if ($public.Count -gt 0) { $steps.Add("Set the privacy of $(Format-CAInvFixName @($public | ForEach-Object displayName)) to **Private**, so users cannot join by themselves.") }
            $steps.Add('Run the test again.')
            $watch = @(
                if ($bare.Count -gt 0) { 'After the move only the administrators of the unit can change the members. Give that role first. Groups in such a unit cannot be used in PIM for Groups or access reviews.' }
                if (@($bare | Where-Object { (Test-Dynamic $_) -or $_.onPremisesSyncEnabled -eq $true }).Count -gt 0) { 'A role-assignable group cannot be dynamic, synced from on-premises or nested. Use an administrative unit for such a group.' }
            )
            $fix = Format-CAInvFix -Goal 'protect every group that decides who a policy applies to.' -Steps $steps -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary $summary -PolicyTable $policyRows -Table $rows -Fact $facts -MaxRows 40 -Expected 'Every group that decides who a policy applies to is role-assignable, or in a restricted management administrative unit and not public.' -AffectedObjects $open -AffectedObjectType Groups -Evidence $evidence -Fix $fix
        }
        $rows = @(@($groups | Sort-Object displayName | ForEach-Object {
            [pscustomobject]@{ Group = (Get-GroupLabel $_); Protection = $(if ($_.isAssignableToRole -eq $true) { 'Role-assignable' } else { 'Restricted management unit' }); 'Dynamic rule' = (Test-Dynamic $_); 'Synced from on-premises' = ((Get-CAInvProperty $_ 'onPremisesSyncEnabled') -eq $true) }
        }) + $deletedRows)
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "CA group protection data unavailable: $($unread[0])" -Table $rows -Fact $facts -Evidence $evidence -Fix (Get-CAInvReadFix -Permission $permission)
        }
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $groups.Count 'group') in policies that are on$(if ($nestedAny) { ', or nested in one,' }) $(if ($groups.Count -eq 1) { 'is' } else { 'are' }) role-assignable or in a restricted management administrative unit." -Table $rows -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "CA group protection data unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
