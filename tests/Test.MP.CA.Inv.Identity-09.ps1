function Test-MpCAInvIdentity09 {
    [MaesterTest(Id='MP.CA.Inv.Identity-09',Title='Number of Global Admins',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cis-m365:1.1.3',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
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
        $summary = "$(Format-CAInvCount $userIds.Count 'user') $(if ($userIds.Count -eq 1) { 'holds' } else { 'hold' }) the Global Administrator role, counting permanent, active time-bound and eligible assignments, directly or through a group. Microsoft recommends fewer than five.$spText"
        $expected = 'Two to four people hold the Global Administrator role, counting active and eligible assignments together.'
        if ($userIds.Count -lt 5 -and $unread.Count -gt 0) { throw $unread[0] }
        if ($userIds.Count -lt 5 -and $untyped -gt 0) { return Complete-CAInvTest -Skipped -SkipReason 'Principal type not returned' -Summary "$(Format-CAInvCount $untyped 'Global Administrator principal') $(if ($untyped -eq 1) { 'has' } else { 'have' }) no type that Graph returned, so the number of people with the role is not known.$spText" -Table $rows -Evidence $ga }
        if ($userIds.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No users with the role' -Summary "No user with the Global Administrator role could be read.$spText" -Table $rows -Evidence $ga }
        if ($userIds.Count -eq 1) { return Complete-CAInvTest -Passed $false -Summary "$summary With one, nobody can step in when that account is locked out." -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga }
        if ($userIds.Count -ge 5) { return Complete-CAInvTest -Passed $false -Summary "$summary$(Format-CAInvUnreadNote -Reasons $unread -Singular 'group')" -Table $rows -Expected $expected -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga }
        Complete-CAInvTest -Passed $true -Summary $summary -Table $rows -AffectedObjects $affected -AffectedObjectType Users -Evidence $ga
    }
    catch { Complete-CAInvTest -Investigate -Summary "Active/eligible role inventory unavailable: $($_.Exception.Message)" }
}
