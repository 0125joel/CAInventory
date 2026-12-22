function Test-MpCAInvDevice13 {
    [MaesterTest(Id='MP.CA.Inv.Device-13',Title='Managed device required for administrators',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Control='cis-m365:5.2.2.9',Service='Graph',Tag='Device',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-alt-admin-device-compliand-hybrid',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $openSlices = @()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies')
        $expected = 'Every enabled user who actively holds an administrator role (the 14 roles in config/admin-roles.json and every role Microsoft Graph labels as privileged) can only get in from a compliant or hybrid joined device, or not at all, through enabled policies for all resources. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Device-13'
        $sorted = Get-CAInvManagedDevicePolicy -Policies $policies
        $none = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted
        $openSlices = @($none.OpenSlices)
        if (@($sorted.Candidates | Where-Object { -not $_.Reason -and $_.AllResources }).Count -eq 0) {
            $affected = @($none.NotCounted | ForEach-Object Policy)
            $lead = if ($none.HasCounted) { "Not every administrator needs a managed device. No counted policy covers: $($none.MissingSlices -join '; ')." }
                else { 'No enabled policy requires a managed device for all resources, so an administrator account can be used from any device.' }
            return Complete-CAInvTest -Passed $false -Summary "$lead$(Get-CAInvManagedDeviceText -Result $none)" -Table @(Get-CAInvManagedDeviceRow -Result $none) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess
        }

        $administrators = Get-CAInvAdministrator
        $externalTypes = 'b2bCollaborationGuest', 'b2bCollaborationMember'
        $external = @($administrators.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -in $externalTypes })
        $users = @($administrators.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -notin $externalTypes })
        $named = Get-CAInvPolicyRole -Policies @($sorted.Candidates | Where-Object { -not $_.Reason } | ForEach-Object Policy)
        if ($users.Count -eq 0 -and $administrators.Unread.Count -gt 0 -and $openSlices.Count -gt 0) { throw "$($administrators.Unread -join ', ') could not be read." }
        $result = Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -Users $users -Roles $administrators.Roles -IgnoreRoleId $named.Custom -UnreadRoleId $named.Unread
        $coverage = $result.Coverage

        $externalText = if ($external.Count -gt 0) { " $(Format-CAInvCount $external.Count 'external user') with such a role $(if ($external.Count -eq 1) { 'is' } else { 'are' }) not judged here (see MP.CA.Inv.Identity-25 and MP.CA.Inv.Identity-20)." } else { '' }
        $unreadText = if ($administrators.Unread.Count -gt 0) { " Part of the role information could not be read, so it is not known whether every administrator is covered: $($administrators.Unread -join ', ')." } else { '' }

        # Holders of other roles are shown and never decide.
        $otherRows = @()
        $otherText = ''
        $others = @($administrators.Other.Users | Where-Object { (Get-CAInvUserGuestType -User $_) -notin $externalTypes })
        if ($others.Count -gt 0) {
            $other = (Get-CAInvManagedDeviceCoverage -Policies $policies -Accepted $accepted -Users $others -Roles $administrators.Other.Roles -IgnoreRoleId $named.Custom -UnreadRoleId $named.Unread).Coverage
            $otherRows = @($other.Rows | Where-Object Result -eq 'Not covered')
            foreach ($row in $otherRows) { $row.Result = 'Not judged' }
            $count = @($other.Uncovered).Count
            if ($count -gt 0) { $otherText = " $(Format-CAInvCount $count 'holder') of other roles $(if ($count -eq 1) { 'is' } else { 'are' }) not covered either; $(if ($count -eq 1) { 'this user is' } else { 'they are' }) shown as Not judged and $(if ($count -eq 1) { 'does' } else { 'do' }) not decide." }
        }

        # A policy on directory roles applies only to built-in roles on the whole tenant (Microsoft Learn).
        $scopeText = ''
        if (@($coverage.Uncovered).Count -gt 0) {
            try {
                $catalog = Get-CAInvRoleCatalog
                $listed = @((Read-CAInvConfig -Name 'admin-roles').phishingResistantRoleTemplateIds.ids.PSObject.Properties.Value)
                $targetable = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($roleId in @(Get-CAInvHeldRoleId | Where-Object { $_ -in $listed -or ($catalog.Roles.ContainsKey($_) -and $catalog.Roles[$_].IsBuiltIn) })) {
                    foreach ($id in @(Get-CAInvRoleHolderIds -RoleId $roleId)) { [void]$targetable.Add([string]$id) }
                }
                $count = @($coverage.Uncovered | Where-Object { -not $targetable.Contains([string]$_.Id) }).Count
                if ($count -gt 0) { $scopeText = " $(Format-CAInvCount $count 'uncovered user') $(if ($count -eq 1) { 'holds' } else { 'hold' }) only a custom role or a role on a smaller scope. A policy on directory roles does not apply to those, so include the user, a group or all users." }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                Write-Verbose "Role holders on the whole tenant could not be read: $($_.Exception.Message)"
            }
        }

        $verdict = $result.Verdict
        if ($verdict -in 'Passed', 'Investigate' -and $administrators.Unread.Count -gt 0) { $verdict = 'Skipped' }

        # Extra fact, after the verdict is known; it never changes it.
        $factText = ''
        $ids = @($users | ForEach-Object { [string]$_.id } | Where-Object { $_ -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' })
        if ($ids.Count -eq $users.Count -and $ids.Count -gt 0 -and $ids.Count -le 500) {
            $list = @($ids | ForEach-Object { "`"$_`"" }) -join ', '
            $fact = Get-CAInvSignInFact -Query "SigninLogs | where TimeGenerated > ago({days}d) and ResultType == `"0`" | where UserId in ($list) | summarize Total = count(), SignIns = countif(tostring(DeviceDetail.isManaged) != `"true`"), Users = dcountif(UserId, tostring(DeviceDetail.isManaged) != `"true`")"
            # Without any successful sign-in in scope the log says nothing.
            if ($fact.Read -and $fact.Rows.Count -gt 0 -and [long](Get-CAInvProperty $fact.Rows[0] 'Total' 0) -gt 0) {
                $signIns = [long]$fact.Rows[0].SignIns
                $factText = if ($signIns -gt 0) { " In the last $($fact.Days) days there were $signIns successful interactive sign-ins by $([long]$fact.Rows[0].Users) of these administrators from a device that is not managed." }
                else { " The logs of the last $($fact.Days) days show no successful interactive sign-in of these administrators from a device that is not managed." }
            }
        }

        $tail = "$externalText$(Get-CAInvManagedDeviceText -Result $result)$factText"
        $affected = @($result.Counted) + @($result.Judge)
        if ($affected.Count -eq 0) { $affected = @($result.NotCounted | ForEach-Object Policy) }

        if ($verdict -eq 'Failed') {
            $roles = @($coverage.Uncovered | ForEach-Object { $administrators.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            $roleText = if ($roles.Count -gt 0) { " Roles with uncovered holders: $($roles -join ', ')." } else { '' }
            $missingText = if ($result.MissingSlices.Count -gt 0) { " No counted policy covers: $($result.MissingSlices -join '; ')." } else { '' }
            $coverage.Summary = "$($coverage.Summary)$roleText$scopeText$unreadText$otherText$tail"
            $coverage.Rows = @($coverage.Rows) + $otherRows
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead "Not every administrator needs a managed device.$missingText" -Expected $expected -AffectedObjects $affected
        }
        $rows = @(@($coverage.Rows) + $otherRows | Where-Object { $_ })
        if ($rows.Count -eq 0) { $rows = @(Get-CAInvManagedDeviceRow -Result $result) }
        if ($verdict -eq 'Skipped') {
            $lead = if ($coverage.Total -eq 0) { $coverage.Summary }
                elseif ($result.Verdict -eq 'Skipped') { "Coverage could not be fully measured. $($coverage.Summary)" }
                elseif ($result.Verdict -eq 'Passed') { 'Every administrator that could be read needs a managed device.' }
                else { "$($result.ProvenCovered) administrators are proven to need a managed device, the others depend on a device filter." }
            return Complete-CAInvTest -Skipped -Summary "$lead$unreadText$otherText$tail" -Table $rows -MaxRows 60 -Expected 'The users, role assignments and role definitions can be read (permission RoleManagement.Read.Directory).' -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $coverage.Evidence
        }
        if ($verdict -eq 'Investigate') {
            $names = @($result.Judge | ForEach-Object { "'$($_.displayName)'" }) -join ', '
            return Complete-CAInvTest -Investigate -Summary "Managed devices for administrators need a judgement: $($result.ProvenCovered) administrators are proven covered, the others depend on the device filter of $names.$otherText$tail" -Table @(Get-CAInvManagedDeviceJudgeRow -Result $result) -Expected $expected -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence $coverage.Evidence
        }
        Complete-CAInvTest -Passed $true -Summary "Every enabled user who actively holds an administrator role can only get in from a compliant or hybrid joined device, or not at all.$($coverage.Note)$otherText$tail" -Table $rows -MaxRows 60 -AffectedObjects $affected -AffectedObjectType ConditionalAccess -Evidence @($affected | ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName } })
    }
    catch {
        # What no policy covers is open for everyone, whoever the users are.
        if ($openSlices.Count -gt 0 -and (Test-CAInvReadError $_)) {
            return Complete-CAInvTest -Passed $false -Summary "Not every administrator needs a managed device. No counted policy covers: $($openSlices -join '; '). The administrators could not be read: $($_.Exception.Message)" -Table @(Get-CAInvManagedDeviceRow -Result $none) -Expected $expected -AffectedObjects @(@($none.Counted) + @($none.Judge)) -AffectedObjectType ConditionalAccess
        }
        Complete-CAInvTest -Investigate -Summary "Managed devices for administrators could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies, users and role assignments can be read.'
    }
}
