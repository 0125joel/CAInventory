function Test-MpCAInvDevice13 {
    [MaesterTest(Id='MP.CA.Inv.Device-13',Title='Managed device required for administrators',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Control='cis-m365:5.2.2.9',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-alt-admin-device-compliand-hybrid',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $openSlices = @()
    $permission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $expected = 'Every enabled administrator is covered by policies that are on and require a compliant or hybrid joined device, or block, for all resources. Only emergency accounts and Directory Synchronization Accounts may be left out.'
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Device-13'
        $sorted = Get-CAInvManagedDevicePolicy -Policies $policies -ClientApp
        $none = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -ClientApp
        $openSlices = @($none.OpenSlices)
        if (@($sorted.Candidates | Where-Object { -not $_.Reason -and $_.AllResources }).Count -eq 0) {
            $affected = @($none.NotCounted | ForEach-Object Policy)
            $summary = if ($none.HasCounted) { "Not every administrator needs a managed device. Open to any device: $($none.MissingSlices -join '; ')." }
                else { 'No policy that is on requires a managed device for all resources. An administrator account can be used from any device.' }
            $facts = Get-CAInvManagedDeviceFact -Result $none
            if (@($none.Counted).Count + @($none.Judge).Count + @($none.NotCounted).Count + @($none.Alternative).Count -eq 0) { $facts['Policies'] = 'None requires a managed device.' }
            return Complete-CAInvTest -Passed $false -Summary $summary -Table @(Get-CAInvManagedDeviceRow -Result $none) -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence $(if (@($affected).Count + @($none.Counted).Count + @($none.Alternative).Count -gt 0) { @($affected) + @($none.Counted) + @($none.Alternative) } else { $policies })) -Fix (Get-CAInvManagedDeviceFix -Result $none -Administrator)
        }

        $administrators = Get-CAInvAdministrator
        $externalTypes = 'b2bCollaborationGuest', 'b2bCollaborationMember'
        $external = @($administrators.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -in $externalTypes })
        $users = @($administrators.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -notin $externalTypes })
        if ($users.Count -eq 0 -and $administrators.Unread.Count -gt 0 -and $openSlices.Count -gt 0) { throw "$($administrators.Unread -join ', ') could not be read." }
        $result = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -Users $users -Roles $administrators.Roles -ClientApp
        $coverage = $result.Coverage
        Set-CAInvManagedDeviceReason -Result $result
        $facts = Get-CAInvManagedDeviceFact -Result $result

        if ($external.Count -gt 0) { $facts['External users'] = "$(Format-CAInvCount $external.Count 'external user') with such a role $(if ($external.Count -eq 1) { 'is' } else { 'are' }) not judged here (see MP.CA.Inv.Identity-25 and MP.CA.Inv.Identity-20)." }
        if ($administrators.Unread.Count -gt 0) { $facts['Not read'] = "Part of the role information could not be read, so it is not known whether every administrator is covered: $($administrators.Unread -join ', ')." }

        # Holders of other roles are shown and never decide.
        $otherRows = @()
        $others = @($administrators.Other.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -notin $externalTypes })
        if ($others.Count -gt 0) {
            $other = (Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -Users $others -Roles $administrators.Other.Roles -ClientApp).Coverage
            $otherRows = @($other.ShortRows | Where-Object Result -eq 'Not covered')
            foreach ($row in $otherRows) { $row.Result = 'Not judged' }
            $count = @($other.Uncovered).Count
            if ($count -gt 0) { $facts['Other roles'] = "$(Format-CAInvCount $count 'holder') of other roles $(if ($count -eq 1) { 'is' } else { 'are' }) not covered either; shown as Not judged, and $(if ($count -eq 1) { 'does' } else { 'do' }) not decide." }
        }

        # A policy on directory roles applies only to built-in roles on the whole tenant (Microsoft Learn).
        $scopeNote = ''
        if (@($coverage.Uncovered).Count -gt 0) {
            try {
                $catalog = Get-CAInvRoleCatalog
                $listed = @((Read-CAInvConfig -Name 'admin-roles').phishingResistantRoleTemplateIds.ids.PSObject.Properties.Value)
                $targetable = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($roleId in @(Get-CAInvHeldRoleId | Where-Object { $_ -in $listed -or ($catalog.Roles.ContainsKey($_) -and $catalog.Roles[$_].IsBuiltIn) })) {
                    foreach ($id in @(Get-CAInvRoleHolderIds -RoleId $roleId)) { [void]$targetable.Add([string]$id) }
                }
                $count = @($coverage.Uncovered | Where-Object { -not $targetable.Contains([string]$_.Id) }).Count
                if ($count -gt 0) {
                    $scopeNote = "$(Format-CAInvCount $count 'uncovered user') $(if ($count -eq 1) { 'holds' } else { 'hold' }) only a custom role or a role on a smaller scope."
                    $facts['Role scope'] = "$scopeNote A policy on directory roles does not apply to those, so include the user, a group or all users."
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                Write-Verbose "Role holders on the whole tenant could not be read: $($_.Exception.Message)"
            }
        }

        $verdict = $result.Verdict
        if ($verdict -in 'Passed', 'Investigate' -and $administrators.Unread.Count -gt 0) { $verdict = 'Skipped' }

        # Extra fact, after the verdict is known; it never changes it.
        $impact = ''
        $ids = @($users | ForEach-Object { [string]$_.id } | Where-Object { $_ -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' })
        if ($ids.Count -eq $users.Count -and $ids.Count -gt 0 -and $ids.Count -le 500) {
            $list = @($ids | ForEach-Object { "`"$_`"" }) -join ', '
            $fact = Get-CAInvSignInFact -Query "SigninLogs | where TimeGenerated > ago({days}d) and ResultType == `"0`" | where UserId in ($list) | $(Get-CAInvUnmanagedSignInKql)"
            # Without any successful sign-in in scope the log says nothing.
            if ($fact.Read -and $fact.Rows.Count -gt 0 -and [long](Get-CAInvProperty $fact.Rows[0] 'Total' 0) -gt 0) {
                $signIns = [long]$fact.Rows[0].SignIns
                $facts['Sign-ins from unmanaged devices'] = if ($signIns -gt 0) { "In the last $($fact.Days) days there were $signIns successful interactive sign-ins by $([long]$fact.Rows[0].Users) of these administrators from a device that is not managed." }
                    else { "The logs of the last $($fact.Days) days show no successful interactive sign-in of these administrators from a device that is not managed." }
                if ($signIns -gt 0) { $impact = "Administrators signed in from an unmanaged device in the last $($fact.Days) days. They lose access until they have a managed one." }
            }
        }

        $affected = @($result.Counted) + @($result.Judge)
        if ($affected.Count -eq 0) { $affected = @($result.NotCounted | ForEach-Object Policy) }
        $policyRows = @(Get-CAInvManagedDeviceRow -Result $result)
        if ($policyRows.Count -eq 0) { $facts['Policies'] = 'None requires a managed device.' }
        $rows = @(@($coverage.ShortRows) + $otherRows | Where-Object { $_ })
        $evidence = @([pscustomobject]@{ policies = @(Get-CAInvPolicyEvidence (@($result.Counted) + @($result.Judge) + @($result.NotCounted | ForEach-Object Policy) + @($result.Alternative))); users = @($coverage.Evidence) })
        $common = @{ PolicyTable = $policyRows; Fact = $facts; Evidence = $evidence; MaxRows = 60 }

        if ($verdict -eq 'Failed') {
            $roles = @($coverage.Uncovered | ForEach-Object { $administrators.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            if ($roles.Count -gt 0) { $facts['Roles with uncovered holders'] = "$($roles -join ', ')." }
            $openText = if ($result.MissingSlices.Count -gt 0) { " Open to any device: $($result.MissingSlices -join '; ')." } else { '' }
            $watch = @($impact, $(if ($scopeNote) { "$scopeNote A policy on directory roles does not reach them: include the user or a group." })) | Where-Object { $_ }
            return Complete-CAInvTest -Passed $false -Summary "Not every administrator needs a managed device. $($coverage.Covered) of $($coverage.Total) are covered.$openText" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix (Get-CAInvManagedDeviceFix -Result $result -WatchOut $watch -Administrator) @common
        }
        if ($verdict -eq 'Skipped') {
            $lead = if ($coverage.Total -eq 0) { 'There is no enabled internal user with an administrator role to judge.' }
                elseif ($result.Verdict -eq 'Skipped') { "Coverage could not be fully measured. $($coverage.Count)" }
                elseif ($result.Verdict -eq 'Passed') { 'Every administrator that could be read needs a managed device.' }
                else { "$($result.ProvenCovered) administrators are proven to need a managed device, the others depend on a device filter." }
            if ($administrators.Unread.Count -gt 0) { $lead += ' Part of the role information could not be read.' }
            $fix = if ($administrators.Unread.Count -gt 0) { Get-CAInvReadFix -Permission 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All' }
                elseif ($coverage.Total -eq 0) { 'Nothing to fix: there is no user to judge.' }
                else { Get-CAInvCoverageSkipFix -Coverage $coverage -Permission $permission }
            if ($coverage.Total -eq 0 -and $administrators.Unread.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary $lead -Table $rows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common }
            return Complete-CAInvTest -Investigate -Undecided -Summary $lead -Table $rows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        if ($verdict -eq 'Investigate') {
            $names = @($result.Judge | ForEach-Object { [string]$_.displayName })
            $fix = Format-CAInvFix -Goal "check the device filter of $(Format-CAInvFixName $names)." -Steps @(
                'Does the rule in the table leave out a device that is not managed? Then it is a gap.'
                'Remove the filter, or set it to **Include filtered devices in policy** with rule `device.isCompliant -ne True -and device.trustType -ne "ServerAD"`.'
                'Is every device that the filter leaves out one you trust? Then there is nothing to fix.'
            ) -Link ([ordered]@{ 'Filter for devices' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-condition-filters-for-devices' })
            return Complete-CAInvTest -Investigate -Summary "$($result.ProvenCovered) $(if ($result.ProvenCovered -eq 1) { 'administrator is' } else { 'administrators are' }) certain to need a managed device. For the others it depends on a device filter that a person must judge." -Table @(Get-CAInvManagedDeviceJudgeRow -Result $result) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix $fix @common
        }
        Complete-CAInvTest -Passed $true -Summary "Every enabled administrator needs a managed device, or is blocked. $($coverage.Count)" -Table $rows -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Fix 'Nothing to fix.' @common
    }
    catch {
        # What no policy covers is open for everyone, whoever the users are.
        if ($openSlices.Count -gt 0 -and (Test-CAInvReadError $_)) {
            return Complete-CAInvTest -Passed $false -Summary "Not every administrator needs a managed device. Open to any device: $($openSlices -join '; ')." -Table @(Get-CAInvManagedDeviceRow -Result $none) -Fact ([ordered]@{ 'Not read' = $_.Exception.Message }) -Expected $expected -AffectedObjects @(@($none.Counted) + @($none.Judge)) -AffectedObjectType ConditionalAccess -Evidence @(Get-CAInvPolicyEvidence (@($none.Counted) + @($none.Judge) + @($none.NotCounted | ForEach-Object Policy))) -Fix (Get-CAInvManagedDeviceFix -Result $none -Administrator)
        }
        Complete-CAInvTest -Investigate -Summary "Managed devices for administrators could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies, users and role assignments can be read.' -Fix (Get-CAInvReadFix -Permission $permission)
    }
}
