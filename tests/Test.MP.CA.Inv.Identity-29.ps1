function Test-MpCAInvIdentity29 {
    [MaesterTest(Id='MP.CA.Inv.Identity-29',Title='No app, managed identity or agent holds a privileged role',Product='entra',Feature='roles',Area='privileged-access',ResourceType='DirectoryRole',Severity='High',UserImpact='Low',ImplementationCost='Medium',Mitre='T1078.004',Control='mcsb-v2:PA-7',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/privileged-roles-permissions',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $checkId = 'MP.CA.Inv.Identity-29'
    $permission = 'RoleManagement.Read.Directory', 'Application.Read.All', 'Group.Read.All', 'User.Read.All', 'Organization.Read.All'
    # Types of a principal that is not a person. A member that Graph calls a user is checked against the agent accounts.
    $nonPerson = '#microsoft.graph.servicePrincipal', '#microsoft.graph.agentIdentity', '#microsoft.graph.agentIdentityBlueprintPrincipal', '#microsoft.graph.agentUser'
    function Get-EnabledText($Value) { if ($null -eq $Value) { 'Not known' } elseif ([bool]$Value) { 'Yes' } else { 'No' } }
    try {
        # The privileged label exists only in beta (Learn, privileged roles and permissions).
        $privileged = @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions' -ApiVersion beta -Filter 'isPrivileged eq true')
        if ($privileged.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'Graph returned no role with the privileged label. Global Administrator always has it, so the read is incomplete.' -Evidence @([pscustomobject]@{ privilegedRoles = @() }) -Fix (Get-CAInvReadFix -Permission $permission) }
        $privilegedIds = @($privileged | ForEach-Object { [string]$_.id; [string]$_.templateId } | Where-Object { $_ } | Select-Object -Unique)

        # As in Identity-25: the PIM schedules with Entra ID P2 or Governance, and the plain role assignments without it.
        # A read that fails never hides a holder that another read proves, so its reason is kept until the verdict.
        $partErrors = [System.Collections.Generic.List[string]]::new()
        $pim = $true
        try { $license = Get-CAInvLicense; $pim = $license.EntraIdP2 -or $license.EntraIdGovernance }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $partErrors.Add([string]$_.Exception.Message)
        }
        $readErrors = $null
        $assignments = @(if ($pim) { Read-CAInvIdentityRole -IncludeEligible -ReadErrors ([ref]$readErrors) } else { Read-CAInvIdentityRole -WithoutPim })
        foreach ($readError in @($readErrors | Where-Object { $_ })) { $partErrors.Add($readError) }
        if ($assignments.Count -eq 0) { return Complete-CAInvTest -Investigate -Undecided -Summary 'No role assignment was read. A tenant always has a Global Administrator, so the read is incomplete.' -Evidence @([pscustomobject]@{ privilegedRoles = @($privileged); assignments = @() }) -Fix (Get-CAInvReadFix -Permission $permission) }
        # A role that could not be read can be privileged. It matters unless a user holds it: a user is judged by its account.
        foreach ($roleError in @($assignments | Where-Object { (Get-CAInvProperty -InputObject $_ -Path 'roleError' -Default '') -and $_.principalType -ne '#microsoft.graph.user' } | ForEach-Object { [string]$_.roleError } | Select-Object -Unique)) { $partErrors.Add($roleError) }
        $assignments = @($assignments | Where-Object { $_.roleDefinitionId -in $privilegedIds -or $_.roleTemplate -in $privilegedIds -or (Get-CAInvProperty -InputObject $_ -Path 'isPrivileged' -Default $false) -eq $true })

        # Every holder: a direct one, or each member of a group that holds the role. Groups inside a group are not holders.
        $groups = @{}
        $unread = [System.Collections.Generic.List[string]]::new()
        $candidates = [System.Collections.Generic.List[object]]::new()
        foreach ($assignment in $assignments) {
            $assignmentLabel = if ($assignment.assignmentType -eq 'Eligible') { 'Eligible' } elseif ($assignment.assignmentType -eq 'Assigned' -and -not $assignment.endDateTime) { 'Permanent' } else { 'Active time-bound' }
            if ([string]$assignment.principalType -eq '#microsoft.graph.group') {
                $groupId = [string]$assignment.principalId
                $through = "Group $(if ($assignment.principalName) { $assignment.principalName } else { $groupId })"
                if (-not $groups.ContainsKey($groupId)) {
                    # A deleted group has no members. A group that cannot be read never hides a holder found elsewhere.
                    $groups[$groupId] = try { @((Read-CAInvIdentityMembership -GroupIds @($groupId) -WithType -ApiVersion beta)[$groupId]) }
                        catch {
                            if (-not (Test-CAInvReadError $_)) { throw }
                            $unread.Add([string]$_.Exception.Message)
                            @()
                        }
                }
                $members = @($groups[$groupId])
            }
            else {
                $through = 'Direct'
                $members = @([pscustomobject]@{ id = [string]$assignment.principalId; type = [string]$assignment.principalType })
            }
            foreach ($member in $members) {
                if (-not $member -or -not $member.id) { continue }
                $type = [string]$member.type
                # A group or device cannot hold a role. A type that is neither a person nor a non-person type is not a holder either.
                if ($type -eq '#microsoft.graph.group' -or $type -eq '#microsoft.graph.device') { continue }
                if ($type -and $type -ne '#microsoft.graph.user' -and $type -notin $nonPerson) { continue }
                $candidates.Add([pscustomobject]@{
                    Id = [string]$member.id
                    Type = $type
                    Role = [string]$assignment.roleName
                    Assignment = $assignmentLabel
                    Through = $through
                    Principal = $(if ($through -eq 'Direct') { [string]$assignment.principalName } else { '' })
                })
            }
        }

        # Kind and name come from the service principals, read only when there is a holder that is not a user.
        # A read that fails keeps the kind general; it does not change the verdict, because the type already proves the holder.
        $servicePrincipals = @{}
        if (@($candidates | Where-Object { $_.Type -ne '#microsoft.graph.user' -and $_.Type -ne '#microsoft.graph.agentUser' }).Count -gt 0) {
            try {
                foreach ($principal in @(Read-CAInvGraph -Uri 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId' -ApiVersion v1.0)) {
                    if ($principal.id) { $servicePrincipals[[string]$principal.id] = $principal }
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
            }
        }
        # An app of this tenant has this tenant as its owner (the same test as MP.CA.Inv.Identity-17).
        $tenantId = ''
        if ($servicePrincipals.Count -gt 0) {
            try { $tenantId = [string](@(Read-CAInvGraph -Uri 'organization?$select=id')[0].id) }
            catch { if (-not (Test-CAInvReadError $_)) { throw } }
        }

        # Each candidate is a service principal, an agent account, a user account, or a holder without a type.
        # A user account is checked against the accounts of agents (Get-CAInvAccountKind): Unknown when that list could not be read.
        $resolved = [System.Collections.Generic.List[object]]::new()
        foreach ($candidate in $candidates) {
            $principal = $servicePrincipals[$candidate.Id]
            $path = if ($principal) { 'ServicePrincipal' }
                elseif ($candidate.Type -eq '#microsoft.graph.agentUser') { 'AgentUser' }
                elseif ($candidate.Type -eq '#microsoft.graph.user') {
                    $account = Get-CAInvAccountKind -UserId $candidate.Id
                    if ($account -eq 'Agent') { 'AgentUser' } elseif ($account -eq 'Unknown') { 'UnknownUser' } else { 'User' }
                }
                elseif ($candidate.Type) { 'ServicePrincipal' }
                else { 'Untyped' }
            $resolved.Add([pscustomobject]@{ Candidate = $candidate; Principal = $principal; Path = $path })
        }

        # The users are read only when an agent account or a holder without a type needs their enabled state or their type.
        $directory = $null
        $directoryError = ''
        if (@($resolved | Where-Object { $_.Path -eq 'AgentUser' -or $_.Path -eq 'Untyped' }).Count -gt 0) {
            try {
                $directory = @{}
                foreach ($user in @(Read-CAInvDirectoryUser)) { if ($user.id) { $directory[[string]$user.id] = $user } }
            }
            catch {
                $directory = $null
                $directoryError = [string]$_.Exception.Message
            }
        }
        if ($directoryError) { $partErrors.Add("The users could not be read: $directoryError") }

        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Identity-29'
        $holders = [System.Collections.Generic.List[object]]::new()
        $unresolved = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $unknownAccounts = $false
        foreach ($item in $resolved) {
            $candidate = $item.Candidate
            $principal = $item.Principal
            $path = $item.Path
            $user = $null
            if ($path -eq 'Untyped') {
                # A holder without a type is a user or an agent account only when the users show it, and otherwise cannot be judged.
                if ($null -ne $directory) { $user = $directory[$candidate.Id] }
                if (-not $user) {
                    [void]$unresolved.Add($candidate.Id)
                    continue
                }
                $account = Get-CAInvAccountKind -UserId $candidate.Id
                $path = if ($account -eq 'Agent') { 'AgentUser' } elseif ($account -eq 'Unknown') { 'UnknownUser' } else { 'User' }
            }
            if ($path -eq 'User') { continue }
            if ($path -eq 'UnknownUser') { $unknownAccounts = $true; continue }

            if ($path -eq 'AgentUser') {
                $user = if ($null -ne $directory) { $directory[$candidate.Id] } else { $null }
                $kind = 'User account of an agent'
                $enabled = if ($user) { Get-EnabledText (Get-CAInvProperty -InputObject $user -Path 'accountEnabled' -Default $null) } else { 'Not known' }
                $name = if ($user -and $user.displayName) { [string]$user.displayName } elseif ($candidate.Principal) { $candidate.Principal } else { $candidate.Id }
            }
            else {
                # An odata type of agentIdentity or agentIdentityBlueprintPrincipal names the agent; a managed identity has its own service principal type.
                $odata = if ($principal) { [string](Get-CAInvProperty -InputObject $principal -Path '@odata.type' -Default '') } else { $candidate.Type }
                $kind = if ($odata -eq '#microsoft.graph.agentIdentity') { 'Agent identity' }
                    elseif ($odata -eq '#microsoft.graph.agentIdentityBlueprintPrincipal') { 'Agent blueprint' }
                    elseif ($principal -and [string](Get-CAInvProperty -InputObject $principal -Path 'servicePrincipalType' -Default '') -eq 'ManagedIdentity') { 'Managed identity' }
                    elseif ($principal -and $tenantId -and [string](Get-CAInvProperty -InputObject $principal -Path 'appOwnerOrganizationId' -Default '') -eq $tenantId) { 'App of this tenant' }
                    elseif ($principal -and $tenantId -and [string](Get-CAInvProperty -InputObject $principal -Path 'appOwnerOrganizationId' -Default '')) { 'App of another organization' }
                    else { 'App, managed identity or agent' }
                $enabled = if ($principal) { Get-EnabledText (Get-CAInvProperty -InputObject $principal -Path 'accountEnabled' -Default $null) } else { 'Not known' }
                $name = if ($principal -and $principal.displayName) { [string]$principal.displayName } elseif ($candidate.Principal) { $candidate.Principal } else { $candidate.Id }
            }
            $holders.Add([pscustomobject]@{
                Id = $candidate.Id
                Name = $name
                Kind = $kind
                Path = $path
                Role = $candidate.Role
                Assignment = $candidate.Assignment
                Through = $candidate.Through
                Enabled = $enabled
                Accepted = $accepted.Names.Contains($candidate.Id)
            })
        }

        $open = @($holders | Where-Object { -not $_.Accepted })
        $openIds = @($open | ForEach-Object Id | Select-Object -Unique)
        $rows = @($holders | Sort-Object @{ Expression = { [bool]$_.Accepted } }, Name | ForEach-Object {
                [pscustomobject]@{ Name = $_.Name; Kind = $_.Kind; Role = $_.Role; Assignment = $_.Assignment; Through = $_.Through; Enabled = $_.Enabled; Accepted = $(if ($_.Accepted) { 'Yes' } else { 'No' }) }
            })
        $facts = [ordered]@{}
        if ($accepted.Note) { $facts['Accepted findings'] = $accepted.Note.Trim() }
        if ($partErrors.Count -gt 0) { $facts['Not read'] = "Not every role assignment could be checked: $($partErrors[0])" }
        $unreadText = Format-CAInvUnreadNote -Reasons $unread -Singular 'group'
        if ($unreadText) { $facts['Groups'] = $unreadText.Trim() }
        if ($unresolved.Count -gt 0) { $facts['Not found'] = "$(Format-CAInvCount $unresolved.Count 'holder without a type') could not be found among the service principals or users: $(@($unresolved | Select-Object -First 3) -join ', ').$(if ($unresolved.Count -gt 3) { ' The raw data lists them all.' })" }
        $facts['Read'] = "$(Format-CAInvCount $assignments.Count 'privileged role assignment')."
        $evidence = @([pscustomobject]@{
                assignments = @($assignments)
                groupMembers = @($groups.Keys | ForEach-Object { [pscustomobject]@{ groupId = $_; members = @($groups[$_]) } })
                holders = @($holders)
                servicePrincipals = @($resolved | Where-Object { $_.Principal } | ForEach-Object { $_.Principal })
                notFound = @($unresolved)
            })
        $common = @{ Table = $rows; Fact = $facts; Evidence = $evidence; MaxRows = 60 }

        if ($openIds.Count -gt 0) {
            $openHolders = @($open | Sort-Object Id -Unique)
            $steps = [System.Collections.Generic.List[string]]::new()
            $steps.Add('Ask the owner of the identity what it does with the role.')
            $steps.Add('Give it only the Graph permissions or the less privileged role it needs.')
            $steps.Add('Test the process that uses the identity, without the role.')
            $direct = @($open | Where-Object Through -eq 'Direct')
            $byGroup = @($open | Where-Object Through -ne 'Direct')
            if ($direct.Count -gt 0) {
                $path = if ($pim) { '**ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Roles**' } else { '**Entra ID** > **Roles & admins**' }
                $steps.Add("Go to $path, open $(Format-CAInvFixName @($direct | ForEach-Object Role)) and remove $(Format-CAInvFixName @($direct | ForEach-Object Name)).")
            }
            if ($byGroup.Count -gt 0) { $steps.Add("Remove $(Format-CAInvFixName @($byGroup | ForEach-Object Name)) from $(Format-CAInvFixName @($byGroup | ForEach-Object { $_.Through -replace '^Group ' })). Look first at what else the group gives access to.") }
            $idList = @($openHolders | Select-Object -First 3 | ForEach-Object { "``$($_.Id)``" }) -join ', '
            $steps.Add("Is the role really needed? Then add ``$checkId|<object id>=yyyy-MM-dd`` to ``CAInventory.AcceptedFindings``, valid for 365 days. Object ids: $idList$(if ($openHolders.Count -gt 3) { '. The raw data has the others' }).")
            $fix = Format-CAInvFix -Goal "take the privileged role away from $(Format-CAInvFixName @($openHolders | ForEach-Object Name))." -Steps $steps -WatchOut @(
                'A process that still uses the role stops when the role is removed. Check that it no longer needs it first.'
                'An accepted holder stays in the table, so the decision remains visible.'
            ) -Link ([ordered]@{ 'Privileged roles and permissions' = 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/privileged-roles-permissions' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $openIds.Count 'app, managed identity or agent' -Plural 'apps, managed identities or agents') $(if ($openIds.Count -eq 1) { 'holds' } else { 'hold' }) a privileged role. Conditional Access for users does not protect them." -Expected 'No app, managed identity or agent holds a privileged role, or each holder is accepted in CAInventory.AcceptedFindings.' -Fix $fix @common
        }
        if ($partErrors.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'No app, managed identity or agent with a privileged role was found, but not every role assignment could be checked.' -Fix (Get-CAInvReadFix -Permission $permission) @common
        }
        if ($unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary "No app, managed identity or agent was found, but the members of $(Format-CAInvCount $unread.Count 'group') with a privileged role could not be read." -Fix (Get-CAInvReadFix -Permission 'Group.Read.All', 'User.Read.All') @common
        }
        if ($unknownAccounts) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'No app, managed identity or agent was found, but the accounts of agents could not be read, so a user holder cannot be told apart from an agent.' -Fix (Get-CAInvReadFix -Permission $permission) @common
        }
        if ($unresolved.Count -gt 0) {
            $fix = Format-CAInvFix -Goal 'find out what the role holders are that have no type and are not among the service principals or users.' -Steps @(
                'Open the raw data and take the ids under `notFound`.'
                'Search each id under **Entra ID** > **Enterprise applications** and **Users**, and under **Deleted users**.'
                'Is the object gone? Then remove its role assignment under **Entra ID** > **Roles & admins**.'
                'Run the test again.'
            )
            return Complete-CAInvTest -Investigate -Undecided -Summary "No app, managed identity or agent was found, but $(Format-CAInvCount $unresolved.Count 'role holder') without a type could not be found." -Fix $fix @common
        }
        if ($holders.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary 'Each app, managed identity or agent that holds a privileged role is accepted in CAInventory.AcceptedFindings.' -Expected 'No app, managed identity or agent holds a privileged role, or each holder is accepted in CAInventory.AcceptedFindings.' -Fix 'Nothing to fix.' @common
        }
        Complete-CAInvTest -Passed $true -Summary 'No app, managed identity or agent holds a privileged role.' -Expected 'No app, managed identity or agent holds a privileged role, or each holder is accepted in CAInventory.AcceptedFindings.' -Fix 'Nothing to fix.' @common
    }
    catch { Complete-CAInvTest -Investigate -Summary "Whether an app, managed identity or agent holds a privileged role could not be checked: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
