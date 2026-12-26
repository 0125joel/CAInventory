function Test-MpCAInvIdentity19 {
    [MaesterTest(Id='MP.CA.Inv.Identity-19',Title='No permanent Global Administrator role for day-to-day admins',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',Mitre='None',Control=('mcsb-v2:PA-2','cis-m365:5.3.1'),Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
    $link = [ordered]@{ 'Plan a PIM deployment' = 'https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-deployment-plan' }
    function Get-Identity19SettingFix { Get-CAInvSettingFix -Name 'CAInventory.EmergencyAccountUpn' -Example '["breakglass1@contoso.onmicrosoft.com"]' -Goal 'tell the check which accounts are your emergency accounts.' }
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) {
            return Complete-CAInvTest -Skipped -SkipReason 'Entra ID P2 not present' -Summary 'Entra ID P2 or Governance is not present. Without PIM an assignment cannot be made eligible, so a permanent assignment cannot be judged.' -Fix (Get-CAInvLicenseFix -License 'Microsoft Entra ID P2 or Entra ID Governance')
        }
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $ga = @($roles | Where-Object {
            $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator'
        })
        # Learn: a Global Administrator cannot remove their own assignment, so a tenant always has one.
        if ($ga.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No Global Administrator assignments read' -Summary 'No Global Administrator assignment was read, active or eligible. A tenant always has one (Learn: a Global Administrator cannot remove their own assignment), so the read is incomplete.' -Fix (Get-CAInvReadFix -Permission $permission) }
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
        # A service principal is no administrator who can use PIM: it is named, never counted as a user.
        $applications = [System.Collections.Generic.HashSet[string]]::new([string[]]@($ga | Where-Object { $_.principalType -like '*servicePrincipal' -and $_.assignmentType -eq 'Assigned' -and -not $_.endDateTime } | ForEach-Object { [string]$_.principalId }))
        foreach ($group in $permanentGroups) {
            try {
                $memberIds = @((Get-CAInvGroupMemberSet -GroupId ([string]$group.principalId)).Ids)
                $services = @((Read-CAInvIdentityMembership -GroupIds ([string]$group.principalId) -WithType)[[string]$group.principalId] | Where-Object { $_.type -like '*servicePrincipal' } | ForEach-Object id)
                foreach ($id in $services) { [void]$applications.Add([string]$id) }
                foreach ($memberId in @($memberIds | Where-Object { $_ -notin $services })) {
                    $viaGroup.Add([pscustomobject]@{ Id = [string]$memberId; Group = $(if ($group.principalName) { [string]$group.principalName } else { [string]$group.principalId }) })
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        }
        $appFact = [ordered]@{}
        if ($applications.Count -gt 0) { $appFact['Not judged'] = "$(Format-CAInvCount $applications.Count 'service principal') $(if ($applications.Count -eq 1) { 'holds' } else { 'hold' }) the role permanently. This check judges only users." }
        function Get-AdminName($Assignment) { $(if ($Assignment.principalName) { [string]$Assignment.principalName } else { [string]$Assignment.principalId }) }
        $allRows = @($ga | Sort-Object principalName | ForEach-Object { [pscustomobject]@{ 'Global Administrator' = Get-AdminName $_; Type = ([string]$_.principalType) -replace '^#microsoft\.graph\.', ''; Assignment = $(if ($_.assignmentType -eq 'Assigned' -and -not $_.endDateTime) { 'Permanent' } elseif ($_.assignmentType -eq 'Eligible') { 'Eligible' } else { 'Active until a set date' }) } })
        if ($permanent.Count -eq 0 -and $viaGroup.Count -eq 0 -and $noType.Count -eq 0 -and $unread.Count -eq 0) {
            $rest = if ($allRows.Assignment -notcontains 'Permanent') { '; all assignments are eligible or time-bound' } else { '' }
            return Complete-CAInvTest -Passed $true -Summary "No user has a permanent Global Administrator assignment$rest." -Table $allRows -Fact $appFact -Evidence $ga -Fix 'Nothing to fix.'
        }
        $daily = @()
        $groupRows = @()
        $groupUserCount = 0
        if ($permanent.Count -gt 0 -or $viaGroup.Count -gt 0) {
            $emergency = @(Read-CAInvEmergencyAccount)
            if ($emergency.Count -eq 0) {
                return Complete-CAInvTest -Skipped -Summary 'No emergency accounts are confirmed, so day-to-day administrators cannot be told apart from them.' -Table $allRows -Evidence $ga -Fix (Get-Identity19SettingFix)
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
            $rows = @($daily | Sort-Object principalName | ForEach-Object { [pscustomobject]@{ Administrator = Get-AdminName $_; Assignment = 'Permanent' } })
            $affected = @($daily | ForEach-Object { [pscustomobject]@{ id = $_.principalId; displayName = Get-AdminName $_ } })
            $facts = [ordered]@{}
            if ($noType.Count -gt 0) { $facts['Incomplete'] = "$(Format-CAInvCount $noType.Count 'assignment') $(if ($noType.Count -eq 1) { 'has' } else { 'have' }) no principal type, so the list of administrators may be incomplete." }
            if ($groupUserCount -gt 0) { $facts['Through a group'] = "$(Format-CAInvCount $groupUserCount 'other user') $(if ($groupUserCount -eq 1) { 'holds' } else { 'hold' }) the role through a group with a permanent assignment. They are listed below and not counted." }
            if ($unread.Count -gt 0) { $facts['Not read'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'group').Trim() }
            $steps = @(
                "Check that $(Format-CAInvFixName @($rows.Administrator)) can do MFA and can activate a role in PIM."
                'Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and add an eligible assignment. Give a smaller role than Global Administrator when that is enough.'
                'Let each person activate the role once.'
                'Remove the permanent assignment.'
                if ($groupUserCount -gt 0) { 'For the users who hold it through a group, use PIM for Groups to make the membership eligible, or give them their own eligible assignment.' }
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal 'make every day-to-day Global Administrator eligible instead of permanent.' -Steps $steps -WatchOut @(
                'Remove the permanent assignment only after the person activated the eligible one.'
                'Keep your emergency accounts permanent: they must work when PIM does not.'
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $daily.Count 'day-to-day administrator') $(if ($daily.Count -eq 1) { 'has' } else { 'have' }) a permanent Global Administrator assignment." -Table $rows -UserTable $groupRows -Fact $facts -MaxRows 40 -Expected 'Only emergency accounts have a permanent Global Administrator assignment. Every other administrator is eligible in PIM.' -AffectedObjects $affected -AffectedObjectType Users -Evidence $daily -Fix $fix
        }
        if ($noType.Count -gt 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary 'Some Global Administrator assignments have no principal type, so the list of administrators is incomplete.' -Table $allRows -Evidence $ga -Fix (Get-CAInvReadFix -Permission $permission)
        }
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Permanent administrator inventory could not be completed: $($unread[0])" -Table $allRows -Evidence $ga -Fix (Get-CAInvReadFix -Permission $permission)
        }
        if ($groupRows.Count -gt 0) {
            $fix = Format-CAInvFix -Goal "make sure nobody holds the role permanently through $(Format-CAInvFixName @($groupRows.Group))." -Steps @(
                'Go to **ID Governance** > **Privileged Identity Management** > **Groups** and open the group.'
                'Is a membership permanent? Then make it eligible, or give the person their own eligible assignment.'
                'This check cannot read PIM for Groups, so it stays Skipped while users hold the role through a group.'
            ) -WatchOut 'Keep your emergency accounts permanent: they must work when PIM does not.' -Link $link
            return Complete-CAInvTest -Skipped -SkipReason 'Assigned through a group' -Summary "$(Format-CAInvCount $groupUserCount 'user') $(if ($groupUserCount -eq 1) { 'holds' } else { 'hold' }) Global Administrator through a group with a permanent assignment. This check cannot tell whether the membership is temporary." -Table $groupRows -Evidence $viaGroup -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary "$(if ($applications.Count -gt 0) { 'Of the users, only' } else { 'Only' }) your emergency accounts have a permanent Global Administrator assignment." -Table $allRows -Fact $appFact -Evidence $ga -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Permanent administrator inventory could not be completed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
