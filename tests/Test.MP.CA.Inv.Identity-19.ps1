function Test-MpCAInvIdentity19 {
    [MaesterTest(Id='MP.CA.Inv.Identity-19',Title='No permanent Global Administrator role for day-to-day admins',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',Mitre='None',Control=('mcsb-v2:PA-2','cis-m365:5.3.1'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) {
            return Complete-CAInvTest -Skipped -SkipReason 'Entra ID P2 not present' -Summary 'Entra ID P2 or Governance is not present. Without PIM an assignment cannot be made eligible, so a permanent assignment cannot be judged.'
        }
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $ga = @($roles | Where-Object {
            $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator'
        })
        # Learn: a Global Administrator cannot remove their own assignment, so a tenant always has one.
        if ($ga.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No Global Administrator assignments read' -Summary 'No Global Administrator assignment was read, active or eligible. A tenant always has one (Learn: a Global Administrator cannot remove their own assignment), so the read is incomplete.' }
        $noType = @($ga | Where-Object { -not $_.principalType })
        $permanent = @($ga | Where-Object {
            $_.principalType -like '*user*' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        # Members of a group with a permanent assignment are not proven permanent: PIM for Groups can make the membership temporary.
        $permanentGroups = @($ga | Where-Object {
            $_.principalType -like '*group' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime
        })
        $unread = [System.Collections.Generic.List[string]]::new()
        $viaGroup = [System.Collections.Generic.List[object]]::new()
        foreach ($group in $permanentGroups) {
            try {
                foreach ($memberId in @((Get-CAInvGroupMemberSet -GroupId ([string]$group.principalId)).Ids)) {
                    $viaGroup.Add([pscustomobject]@{ Id = [string]$memberId; Group = $(if ($group.principalName) { [string]$group.principalName } else { [string]$group.principalId }) })
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        }
        if ($permanent.Count -eq 0 -and $viaGroup.Count -eq 0 -and $noType.Count -eq 0 -and $unread.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No user has a permanent Global Administrator assignment; all assignments are eligible or time-bound.'
        }
        $daily = @()
        $groupRows = @()
        $groupUserCount = 0
        if ($permanent.Count -gt 0 -or $viaGroup.Count -gt 0) {
            $emergency = @(Read-CAInvEmergencyAccount)
            if ($emergency.Count -eq 0) {
                return Complete-CAInvTest -Skipped -Summary 'No emergency accounts are confirmed, so day-to-day administrators cannot be told apart from them. Set CAInventory.EmergencyAccountUpn or CAInventory.EmergencyAccountId.'
            }
            $ids = @($emergency | ForEach-Object { $_.id })
            $daily = @($permanent | Where-Object { $_.principalId -notin $ids })
            $dailyIds = @($daily | ForEach-Object { [string]$_.principalId })
            $throughGroup = @($viaGroup | Where-Object { $_.Id -notin $ids -and $_.Id -notin $dailyIds })
            $memberNames = if ($throughGroup.Count -gt 0) { Resolve-CAInvName -Id @($throughGroup | ForEach-Object { $_.Id }) -Max 50 } else { @{} }
            $groupRows = @($throughGroup | Sort-Object { [string]$memberNames[$_.Id] }, Group | ForEach-Object { [pscustomobject]@{ Administrator = [string]$memberNames[$_.Id]; Group = $_.Group } })
            $groupUserCount = @($throughGroup | ForEach-Object { $_.Id } | Select-Object -Unique).Count
        }
        if ($daily.Count -gt 0) {
            $rows = @($daily | Sort-Object principalName | ForEach-Object { [pscustomobject]@{ Administrator = $(if ($_.principalName) { $_.principalName } else { $_.principalId }); Assignment = 'Permanent' } })
            $affected = @($daily | ForEach-Object { [pscustomobject]@{ id = $_.principalId; displayName = $(if ($_.principalName) { $_.principalName } else { $_.principalId }) } })
            $extra = ''
            if ($noType.Count -gt 0) { $extra += " $(Format-CAInvCount $noType.Count 'assignment') $(if ($noType.Count -eq 1) { 'has' } else { 'have' }) no principal type, so the list of administrators may be incomplete." }
            if ($groupUserCount -gt 0) { $extra += " $(Format-CAInvCount $groupUserCount 'other user') $(if ($groupUserCount -eq 1) { 'holds' } else { 'hold' }) the role through a group with a permanent assignment; that is not counted here." }
            $extra += Format-CAInvUnreadNote -Reasons $unread -Singular 'group'
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $daily.Count 'day-to-day administrator') $(if ($daily.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment, not counting your emergency accounts.$extra" -Table $rows -Expected 'Only emergency accounts have a permanent Global Administrator assignment. Make the assignment of every other administrator eligible in PIM.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $daily
        }
        if ($noType.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary 'Some Global Administrator assignments have no principal type, so the list of administrators is incomplete.'
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($groupRows.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Assigned through a group' -Summary "$(Format-CAInvCount $groupUserCount 'user') $(if ($groupUserCount -eq 1) { 'holds' } else { 'hold' }) Global Administrator through a group with a permanent assignment. PIM for Groups can make that membership temporary, and this check cannot read that." -Table $groupRows -Evidence $viaGroup
        }
        Complete-CAInvTest -Passed $true -Summary 'Only your emergency accounts have a permanent Global Administrator assignment.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent administrator inventory could not be completed: $($_.Exception.Message)" }
}
