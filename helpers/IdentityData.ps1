function Read-CAInvIdentityUser {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvIdentityUser'
    Read-CAInvGraph -Uri 'users?$select=id,userPrincipalName,displayName,userType,accountEnabled,onPremisesSyncEnabled,externalUserState,creationType,signInActivity&$top=500' -ApiVersion v1.0
}

function Read-CAInvDirectoryUser {
    <#
    .SYNOPSIS
    Every user object with the fields the coverage checks need, read once per run (run store Directory).
    .DESCRIPTION
    The same users read as Read-CAInvIdentityUser, without signInActivity (which needs AuditLog.Read.All and
    Microsoft Entra ID P1) and with the fields that tell a guest or external user apart. A failed read is kept for
    the run and throws on every call, so each coverage check reports it the same way.
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvDirectoryUser'
    $store = Get-CAInvRunStore -Name Directory
    if (-not $store.ContainsKey('users')) {
        try {
            $select = @{ '$select' = 'id,userPrincipalName,displayName,userType,accountEnabled,onPremisesSyncEnabled,externalUserState,creationType' }
            $store['users'] = @{ Users = @(Read-CAInvGraph -Uri 'users' -QueryParameters $select -ApiVersion v1.0); Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store['users'] = @{ Users = @(); Error = [string]$_.Exception.Message }
        }
    }
    if ($store['users'].Error) { throw "The users could not be read: $($store['users'].Error)" }
    $store['users'].Users
}

function Get-CAInvAgentUserId {
    <#
    .SYNOPSIS
    Ids of the user accounts of agents (agentUser), read once per run (run store Directory).
    .DESCRIPTION
    Such an account is a user object, but Conditional Access policies for all users or for groups do not apply to it,
    and it cannot have a password or passkey (Learn). When the list cannot be read it is empty; an account that Graph
    returns with its own type is then still recognized by the caller.
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Get-CAInvAgentUserId'
    $store = Get-CAInvRunStore -Name Directory
    if (-not $store.ContainsKey('agentUsers')) {
        $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        try {
            foreach ($agent in @(Read-CAInvGraph -Uri 'users/microsoft.graph.agentUser' -QueryParameters @{ '$select' = 'id' } -ApiVersion v1.0)) {
                if ($agent -and $agent.id) { [void]$ids.Add([string]$agent.id) }
            }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store['agentUsersUnread'] = $true
            Write-CAInvTrace "user accounts of agents not read: $($_.Exception.Message)"
            Write-Verbose "The user accounts of agents could not be read: $($_.Exception.Message)"
        }
        $store['agentUsers'] = $ids
    }
    , $store['agentUsers']
}

function Get-CAInvAccountKind {
    # Whether a user id belongs to an agent or a person: Agent, User, or Unknown when the accounts of agents could not be read.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $UserId)
    if ((Get-CAInvAgentUserId).Contains($UserId)) { return 'Agent' }
    if ((Get-CAInvRunStore -Name Directory)['agentUsersUnread']) { 'Unknown' } else { 'User' }
}

function Get-CAInvGroupMemberSet {
    <#
    .SYNOPSIS
    The transitive member ids of a group as a set, read once per group and run (run store Directory).
    .DESCRIPTION
    A group inside the group is not a member itself: its members are already in the transitive list.
    Returns Ids (a case-insensitive HashSet) and Gone. A group that returns 404 no longer exists: Gone is true and
    it has no members, the rule Read-CAInvIdentityMembership applies for MP.CA.Inv.Foundation-05. Any other read
    error is kept for the run and throws on every call.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $GroupId)
    $store = Get-CAInvRunStore -Name Directory
    $key = "members|$GroupId"
    if (-not $store.ContainsKey($key)) {
        try {
            $gone = @()
            $members = Read-CAInvIdentityMembership -GroupIds @($GroupId) -MissingGroupIds ([ref]$gone) -WithType
            $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($member in @($members[$GroupId])) {
                $id = if ($member -is [string]) { $member } else { [string](Get-CAInvProperty $member 'id' '') }
                if ($id -and [string](Get-CAInvProperty $member 'type' '') -ne '#microsoft.graph.group') { [void]$ids.Add($id) }
            }
            $store[$key] = @{ Ids = $ids; Gone = $GroupId -in @($gone); Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store[$key] = @{ Ids = $null; Gone = $false; Error = [string]$_.Exception.Message }
        }
    }
    $entry = $store[$key]
    if ($entry.Error) { throw "The members of group $GroupId could not be read: $($entry.Error)" }
    [pscustomobject]@{ Ids = $entry.Ids; Gone = [bool]$entry.Gone }
}

function Test-CAInvPimAvailable {
    <#
    .SYNOPSIS
    False only when the licenses prove that the tenant has no PIM (no Entra ID P2 and no Governance).
    .DESCRIPTION
    Without PIM the role schedules are not a source; roleManagement/directory/roleAssignments holds the assignments.
    Licenses that cannot be read prove nothing, so the schedules are read then.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    Write-CAInvTrace 'helper Test-CAInvPimAvailable'
    try { $license = Get-CAInvLicense }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        return $true
    }
    [bool]($license.EntraIdP2 -or $license.EntraIdGovernance)
}

function Read-CAInvPlainRoleAssignment {
    <#
    .SYNOPSIS
    The role assignments of a tenant without PIM, without those of groups from another tenant.
    .DESCRIPTION
    roleAssignments also returns roles given to groups of a partner tenant, which the PIM schedules leave out. Those
    groups do not exist in this tenant, so their members cannot be read here. principalOrganizationId is the home
    tenant of the principal. Only a group is left out: a guest is a user object in this tenant and must stay visible.
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvPlainRoleAssignment'
    $tenantId = [string](Get-CAInvProperty -InputObject (Get-MgContext) -Path 'TenantId' -Default '')
    foreach ($assignment in @(Read-CAInvGraph -Uri 'roleManagement/directory/roleAssignments?$expand=principal' -ApiVersion v1.0)) {
        if (-not $assignment) { continue }
        $homeTenant = [string](Get-CAInvProperty -InputObject $assignment -Path 'principalOrganizationId' -Default '')
        $type = [string](Get-CAInvProperty -InputObject $assignment -Path 'principal.@odata.type' -Default '')
        if ($type -eq '#microsoft.graph.group' -and $tenantId -and $homeTenant -and $homeTenant -ne $tenantId) { continue }
        $assignment
    }
}

function Read-CAInvUnlistedRoleDefinition {
    <#
    .SYNOPSIS
    A role definition that the list of role definitions leaves out, read by its id.
    .DESCRIPTION
    Graph leaves deprecated roles, such as AdHoc License Administrator, out of the list, but an assignment can still
    point to one. Read from beta, because only beta says whether the role is privileged. Without that label the role
    cannot be judged, so this throws.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Id)
    Write-CAInvTrace 'helper Read-CAInvUnlistedRoleDefinition'
    try { $definition = @(Read-CAInvGraph -Uri "roleManagement/directory/roleDefinitions/$Id" -ApiVersion beta)[0] }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        throw "Role definition $Id could not be resolved: $($_.Exception.Message)"
    }
    $label = Get-CAInvProperty -InputObject $definition -Path 'isPrivileged' -Default $null
    if (-not $definition -or $label -isnot [bool]) { throw "Role definition $Id could not be resolved." }
    $definition
}

function Read-CAInvIdentityRole {
    [CmdletBinding()]
    param(
        [switch] $IncludeEligible,
        # Without PIM (no Entra ID P2 or Governance) there are no schedules: read the plain role assignments, all permanent.
        # Chosen automatically when the licenses show that PIM is not available.
        [switch] $WithoutPim,
        # Receives the reasons of the assignment reads (active, eligible) that failed. Without it the first read error is thrown.
        # With it a failed read does not hide what the other read returns; when nothing could be read the error is thrown.
        [ref] $ReadErrors
    )
    Write-CAInvTrace 'helper Read-CAInvIdentityRole'
    $definitions = @{}
    foreach ($definition in @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)) {
        $definitions[[string]$definition.id] = $definition
    }
    $instances = [System.Collections.Generic.List[object]]::new()
    $plain = $WithoutPim -or -not (Test-CAInvPimAvailable)
    $sources = @(
        if ($plain) { [pscustomobject]@{ Uri = 'roleManagement/directory/roleAssignments?$expand=principal'; Type = 'Assigned' } }
        else {
            [pscustomobject]@{ Uri = 'roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal'; Type = '' }
            if ($IncludeEligible) { [pscustomobject]@{ Uri = 'roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal'; Type = 'Eligible' } }
        }
    )
    $failed = [System.Collections.Generic.List[string]]::new()
    foreach ($source in $sources) {
        try {
            foreach ($instance in @(if ($plain) { Read-CAInvPlainRoleAssignment } else { Read-CAInvGraph -Uri $source.Uri -ApiVersion v1.0 })) {
                $instances.Add([pscustomobject]@{
                    principal = $instance.principal
                    principalId = $instance.principalId
                    roleDefinitionId = $instance.roleDefinitionId
                    assignmentType = $(if ($source.Type) { $source.Type } else { $instance.assignmentType })
                    endDateTime = $instance.endDateTime
                    directoryScopeId = Get-CAInvProperty -InputObject $instance -Path 'directoryScopeId' -Default '/'
                })
            }
        }
        catch {
            if ($null -eq $ReadErrors -or -not (Test-CAInvReadError $_)) { throw }
            $failed.Add([string]$_.Exception.Message)
            if ($failed.Count -eq $sources.Count) { throw }
        }
    }
    if ($null -ne $ReadErrors) { $ReadErrors.Value = @($failed) }
    $agentUsers = Get-CAInvAgentUserId
    foreach ($instance in $instances) {
        $roleId = [string]$instance.roleDefinitionId
        if (-not $definitions.ContainsKey($roleId)) {
            # A built-in role has the same id in every tenant, so a role that cannot be read is never mistaken for a known one.
            # Its rows stay, with the reason, so it does not hide what the other roles prove.
            $definitions[$roleId] = try { Read-CAInvUnlistedRoleDefinition -Id $roleId }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    [pscustomobject]@{ displayName = "Unknown role ($roleId)"; templateId = $roleId; roleError = [string]$_.Exception.Message }
                }
        }
        $definition = $definitions[$roleId]
        $principal = Get-CAInvProperty -InputObject $instance -Path 'principal' -Default $null
        $principalId = Get-CAInvProperty -InputObject $principal -Path 'id' -Default $instance.principalId
        $principalType = Get-CAInvProperty -InputObject $principal -Path '@odata.type' -Default ''
        if ($principalType -eq '#microsoft.graph.user' -and $agentUsers.Contains([string]$principalId)) { $principalType = '#microsoft.graph.agentUser' }
        $row = [ordered]@{
            principalId = $principalId
            principalType = $principalType
            principalName = Get-CAInvProperty -InputObject $principal -Path 'displayName' -Default ''
            roleName = $definition.displayName
            roleTemplate = $definition.templateId
            roleDefinitionId = $roleId
            assignmentType = $instance.assignmentType
            endDateTime = $instance.endDateTime
        }
        # Only an assignment on a smaller scope, such as an administrative unit, gets this field.
        if ($instance.directoryScopeId -ne '/') { $row['directoryScopeId'] = [string]$instance.directoryScopeId }
        # Only a role that the list leaves out gets these fields: whether it is privileged, or why it could not be read.
        # MP.CA.Inv.Identity-25 reads the label of the listed roles itself.
        foreach ($name in 'isPrivileged', 'roleError') {
            $value = Get-CAInvProperty -InputObject $definition -Path $name -Default $null
            if ($null -ne $value) { $row[$name] = $value }
        }
        [pscustomobject]$row
    }
}

function Read-CAInvIdentityMembership {
    [CmdletBinding()]
    param([string[]] $GroupIds, [switch] $Direct, [ref] $MissingGroupIds,
        # Return each member as id and @odata.type (empty when Graph does not return it) instead of the id alone.
        [switch] $WithType,
        # beta when a service principal among the members decides: v1.0 leaves those out (Microsoft Graph known issues).
        [ValidateSet('v1.0', 'beta')] [string] $ApiVersion = 'v1.0')
    Write-CAInvTrace 'helper Read-CAInvIdentityMembership'
    $members = @{}
    $missing = [System.Collections.Generic.List[string]]::new()
    $relationship = if ($Direct) { 'members' } else { 'transitiveMembers' }
    # Each group is read once per run and relationship (run store Directory), so the checks that share a group do not read it again.
    $store = Get-CAInvRunStore -Name Directory
    foreach ($id in @($GroupIds | Where-Object { $_ } | Select-Object -Unique)) {
        $key = "membersRaw|$ApiVersion|$relationship|$id"
        if (-not $store.ContainsKey($key)) {
            try {
                # Only id and type are kept: the raw Graph objects would be a second copy of every member for the run.
                $items = @(Read-CAInvGraph -Uri "groups/$id/$relationship`?`$select=id" -ApiVersion $ApiVersion | ForEach-Object {
                    [pscustomobject]@{ id = [string]$_.id; type = [string](Get-CAInvProperty $_ '@odata.type' '') }
                })
                $store[$key] = @{ Items = $items; Gone = $false; Error = $null }
            }
            catch {
                $record = $_
                # A group that no longer exists has no members; other failures are kept for the run and still abort the caller.
                if (Test-CAInvGraphNotFound $record) { $store[$key] = @{ Items = @(); Gone = $true; Error = $null } }
                else { $store[$key] = @{ Items = @(); Gone = $false; Error = $record }; throw $record }
            }
        }
        $entry = $store[$key]
        if ($entry.Error) { throw $entry.Error }
        if ($entry.Gone) {
            $members[$id] = @()
            $missing.Add($id)
            continue
        }
        $read = @($entry.Items)
        $members[$id] = if ($WithType) { $read } else { @($read | ForEach-Object { $_.id }) }
    }
    if ($PSBoundParameters.ContainsKey('MissingGroupIds')) { $MissingGroupIds.Value = $missing.ToArray() }
    return $members
}

function Get-CAInvIdentityActivity {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Users)
    Write-CAInvTrace 'helper Get-CAInvIdentityActivity'
    $anyActivity = $false
    $rows = @(foreach ($user in $Users) {
        $last = $null
        foreach ($field in @('lastSignInDateTime', 'lastNonInteractiveSignInDateTime', 'lastSuccessfulSignInDateTime')) {
            $value = Get-CAInvProperty -InputObject $user -Path "signInActivity.$field" -Default $null
            if ([string]::IsNullOrWhiteSpace([string]$value)) { continue }
            $anyActivity = $true
            $parsed = [datetimeoffset]::MinValue
            if ($value -is [datetimeoffset]) { $parsed = $value }
            elseif ($value -is [datetime]) { $parsed = [datetimeoffset]::new($value.ToUniversalTime()) }
            elseif (-not [datetimeoffset]::TryParse([string]$value, [cultureinfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
                throw "Invalid sign-in activity timestamp for $($user.id)."
            }
            if ($null -eq $last -or $parsed -gt $last) { $last = $parsed }
        }
        [pscustomobject]@{ User = $user; LastSignIn = $last }
    })
    [pscustomobject]@{ HasActivityData = $anyActivity; Rows = $rows }
}

function Get-CAInvPermanentGlobalAdminId {
    <#
    .SYNOPSIS
    Ids of the principals with a permanent Global Administrator assignment.
    .DESCRIPTION
    With -ViaGroup the members of a group with a permanent assignment count too. Without PIM a membership is always
    permanent, so they are added to the ids. With PIM it can be temporary (PIM for Groups, which the pack does not
    read), so they come back as Unproven. Unread holds the reason for each group whose members cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowEmptyCollection()] [object[]] $Roles,
        [switch] $UsersOnly,
        [ref] $ViaGroup
    )
    Write-CAInvTrace 'helper Get-CAInvPermanentGlobalAdminId'
    $source = if ($PSBoundParameters.ContainsKey('Roles')) { @($Roles) } else { @(Read-CAInvIdentityRole) }
    $ids = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $groups = [System.Collections.Generic.List[string]]::new()
    foreach ($role in $source) {
        if ($role.roleTemplate -ne '62e90394-69f5-4237-9190-012177145e10' -and $role.roleName -ne 'Global Administrator') { continue }
        if ($role.assignmentType -ne 'Assigned') { continue }
        if (-not [string]::IsNullOrEmpty([string]$role.endDateTime)) { continue }
        if ($role.principalType -like '*group') { $groups.Add([string]$role.principalId) }
        if ($UsersOnly -and $role.principalType -notlike '*user*') { continue }
        $id = [string]$role.principalId
        if ($id -and $seen.Add($id)) { $ids.Add($id) }
    }
    if ($ViaGroup) {
        $members = [System.Collections.Generic.List[string]]::new()
        $unread = [System.Collections.Generic.List[string]]::new()
        foreach ($groupId in $groups) {
            try {
                $read = Read-CAInvIdentityMembership -GroupIds @($groupId) -WithType
                foreach ($member in @($read[$groupId])) {
                    # A group without members comes back as one empty item.
                    if (-not $member -or -not $member.id) { continue }
                    if ($UsersOnly -and $member.type -and $member.type -ne '#microsoft.graph.user') { continue }
                    $members.Add([string]$member.id)
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add([string]$_.Exception.Message)
            }
        }
        $unproven = @()
        if ($members.Count -gt 0) {
            if (Test-CAInvPimAvailable) { $unproven = @($members | Where-Object { -not $seen.Contains($_) } | Select-Object -Unique) }
            else { foreach ($id in $members) { if ($seen.Add($id)) { $ids.Add($id) } } }
        }
        $ViaGroup.Value = [pscustomobject]@{ Unproven = [string[]]$unproven; Unread = [string[]]$unread.ToArray() }
    }
    return [string[]]$ids.ToArray()
}

function Get-CAInvEmergencyCandidateId {
    <#
    .SYNOPSIS
    Ids of the Global Administrators that are not judged while no emergency account is configured, read once per run.
    .DESCRIPTION
    Microsoft asks for a permanent Global Administrator assignment, so any other user cannot be one. A member of a
    group with that role counts, also with PIM, where the membership is not proven permanent.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    Write-CAInvTrace 'helper Get-CAInvEmergencyCandidateId'
    $store = Get-CAInvRunStore -Name Directory
    if (-not $store.ContainsKey('emergencyCandidates')) {
        # A role held through a group counts. With PIM that is not proven permanent, but the user can still be one.
        $via = $null
        $ids = @(Get-CAInvPermanentGlobalAdminId -UsersOnly -ViaGroup ([ref]$via))
        # A group that cannot be read may hold the emergency account, so the list is not known then.
        if ($via.Unread.Count -gt 0) { throw ($via.Unread -join ' ') }
        $store['emergencyCandidates'] = @(@($ids) + @($via.Unproven) | Select-Object -Unique)
    }
    @($store['emergencyCandidates'])
}

function Get-CAInvUserActivityBucket {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [bool] $HasActivityData,
        [AllowNull()] $LastSignIn,
        [int] $WindowDays = 90,
        [datetimeoffset] $ReferenceTime = [datetimeoffset]::UtcNow
    )
    if (-not $HasActivityData) { return 'unknown' }
    if ($null -eq $LastSignIn) { return 'dormant/cleanup' }
    $parsed = [datetimeoffset]::MinValue
    if ($LastSignIn -is [datetimeoffset]) { $parsed = $LastSignIn }
    elseif ($LastSignIn -is [datetime]) { $parsed = [datetimeoffset]::new($LastSignIn.ToUniversalTime()) }
    elseif ([string]::IsNullOrWhiteSpace([string]$LastSignIn) -or -not [datetimeoffset]::TryParse([string]$LastSignIn, [cultureinfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return 'dormant/cleanup'
    }
    if ($parsed -ge $ReferenceTime.AddDays(-$WindowDays)) { return 'active' }
    return 'dormant/cleanup'
}
