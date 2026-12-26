function Test-MpCAInvIdentity09 {
    [MaesterTest(Id='MP.CA.Inv.Identity-09',Title='Number of Global Admins',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cis-m365:1.1.3',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'RoleManagement.Read.Directory', 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
    $link = [ordered]@{ 'Best practices for Microsoft Entra roles' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices' }
    try {
        $roles = @(Read-CAInvIdentityRole -IncludeEligible)
        $ga = @($roles | Where-Object { $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator' })
        $groupMembers = @{}
        # A group that cannot be read may add people, so it never hides a count of five or more.
        $unread = [System.Collections.Generic.List[string]]::new()
        # Learn and CIS 1.1.3: a principal whose type Graph does not return is not known to be a person.
        $untyped = 0
        $people = [System.Collections.Generic.List[object]]::new()
        $servicePrincipals = [System.Collections.Generic.List[object]]::new()
        foreach ($assignment in $ga) {
            $type = [string]$assignment.principalType
            $kind = if ($assignment.assignmentType -eq 'Eligible') { 'Eligible' }
                elseif ($assignment.assignmentType -eq 'Assigned' -and [string]::IsNullOrEmpty([string]$assignment.endDateTime)) { 'Permanent' }
                else { 'Active time-bound' }
            if ($type -like '*group') {
                $groupId = [string]$assignment.principalId
                if (-not $groupMembers.ContainsKey($groupId)) {
                    $groupMembers[$groupId] = try { @(Read-CAInvGraph -Uri "groups/$groupId/transitiveMembers?`$select=id,displayName,userPrincipalName" -ApiVersion v1.0) }
                        catch {
                            if (-not (Test-CAInvGraphNotFound $_)) {
                                if (-not (Test-CAInvReadError $_)) { throw }
                                $unread.Add($_.Exception.Message)
                            }
                            @()
                        }
                }
                $groupName = if ($assignment.principalName) { [string]$assignment.principalName } else { $groupId }
                foreach ($member in $groupMembers[$groupId]) {
                    $entry = [pscustomobject]@{ id = [string]$member.id; displayName = $(if ($member.displayName) { [string]$member.displayName } else { [string]$member.id }); Assignment = $kind; ViaGroup = $groupName }
                    $memberType = [string](Get-CAInvProperty $member '@odata.type' '')
                    if (-not $memberType) { $untyped++ }
                    if ($memberType -like '*user') { $people.Add($entry) }
                    elseif ($memberType -like '*servicePrincipal') { $servicePrincipals.Add($entry) }
                }
            }
            else {
                $entry = [pscustomobject]@{ id = [string]$assignment.principalId; displayName = $(if ($assignment.principalName) { [string]$assignment.principalName } else { [string]$assignment.principalId }); Assignment = $kind; ViaGroup = '' }
                if (-not $type -or -not ($type -like '*user' -or $type -like '*servicePrincipal' -or $type -like '*group')) { $untyped++ }
                if ($type -like '*user') { $people.Add($entry) }
                elseif ($type -like '*servicePrincipal') { $servicePrincipals.Add($entry) }
            }
        }
        $userIds = @($people | ForEach-Object id | Select-Object -Unique)
        $order = @{ 'Permanent' = 0; 'Active time-bound' = 1; 'Eligible' = 2 }
        $rows = @(
            $people | Sort-Object displayName, { $order[$_.Assignment] }, ViaGroup | ForEach-Object {
                [pscustomobject]@{ User = $_.displayName; Assignment = $_.Assignment; 'Via group' = $_.ViaGroup }
            }
            # Listed after the people and not counted: Microsoft's advice is about people.
            $servicePrincipals | Sort-Object displayName | ForEach-Object {
                [pscustomobject]@{ User = "Service principal: $($_.displayName) (not counted)"; Assignment = $_.Assignment; 'Via group' = $_.ViaGroup }
            }
        )
        $affected = @($people | Sort-Object id -Unique | ForEach-Object { [pscustomobject]@{ id = $_.id; displayName = $_.displayName } })
        $spCount = @($servicePrincipals | ForEach-Object id | Select-Object -Unique).Count
        $spText = if ($spCount) { " $(Format-CAInvCount $spCount 'service principal') also $(if ($spCount -eq 1) { 'holds the role and is' } else { 'hold the role and are' }) not counted." } else { '' }
        $summary = "$(Format-CAInvCount $userIds.Count 'user') $(if ($userIds.Count -eq 1) { 'holds' } else { 'hold' }) the Global Administrator role.$spText"
        $facts = [ordered]@{ Counted = 'Permanent, active time-bound and eligible assignments, directly or through a group.' }
        if ($unread.Count -gt 0) { $facts['Not read'] = (Format-CAInvUnreadNote -Reasons $unread -Singular 'group').Trim() }
        $expected = 'Two to four people hold Global Administrator, active and eligible together (Microsoft: fewer than five; CIS 1.1.3: two to four).'
        if ($userIds.Count -lt 5 -and $unread.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "Active/eligible role inventory unavailable: $($unread[0])" -Table $rows -Evidence $ga -Fix (Get-CAInvReadFix -Permission $permission)
        }
        if ($userIds.Count -lt 5 -and $untyped -gt 0) { return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary "$(Format-CAInvCount $untyped 'Global Administrator principal') $(if ($untyped -eq 1) { 'has' } else { 'have' }) no type that Graph returned, so the number of people with the role is not known.$spText" -Table $rows -Evidence $ga -Fix (Get-CAInvReadFix -Permission $permission) }
        if ($userIds.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No users with the role' -Summary "No user with the Global Administrator role could be read.$spText" -Table $rows -Evidence $ga -Fix 'Nothing to fix from this result: no user with the role was read, so there is nobody to count.' }
        $groupNames = @($people | ForEach-Object ViaGroup | Where-Object { $_ } | Sort-Object -Unique)
        $pim = Test-CAInvPimAvailable
        if ($userIds.Count -eq 1) {
            $fix = Format-CAInvFix -Goal 'have a second account that can step in: two emergency accounts with the role.' -Steps @(
                'Create a second emergency access account that is cloud-only.'
                $(if ($pim) { 'Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and add it to **Global Administrator**, permanently active.' } else { 'Go to **Entra ID** > **Roles & admins**, open **Global Administrator**, select **Add assignments** and add it.' })
                'Run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Passed $false -Summary "$summary With one, nobody can step in when that account is locked out." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga -Fix $fix
        }
        if ($userIds.Count -ge 5) {
            $steps = @(
                $(if ($pim) { 'Go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and open **Global Administrator**.' } else { 'Go to **Entra ID** > **Roles & admins** and open **Global Administrator**.' })
                "Ask which work needs this role for each of the $($userIds.Count) people, and give a smaller role that fits, such as Exchange Administrator or User Administrator."
                if ($groupNames.Count -gt 0) { "Also review $(Format-CAInvFixName $groupNames): every member of a group with the role counts." }
                "Remove the Global Administrator assignment until two to four people are left.$(if ($pim) { ' Making it eligible does not lower the number.' })"
                'Run the test again.'
            )
            $fix = Format-CAInvFix -Goal "bring the people with Global Administrator from $($userIds.Count) down to four or fewer." -Steps $steps -WatchOut 'Keep your two emergency accounts in the role. They are part of the two to four.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary $summary -Table $rows -Fact $facts -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Active/eligible role inventory unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
