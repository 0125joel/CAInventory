function Test-CAInvPolicyIncludesUser {
    <#
    .SYNOPSIS
    True when the user assignment of the policy includes the user: includeUsers holds 'All' or the user id, an
    included group has the user as a transitive member, or the policy includes any directory role.
    .DESCRIPTION
    Decides on inclusion only and ignores exclusions. Anything else does not include a member user: 'None',
    'AllAgentIdUsers', guests or external users only, or no user include at all (a policy for workload or agent
    identities). That way a policy aimed at agents is left out even when Graph returns no agent fields.
    Role membership is not resolved: any included role counts as including the user, the safe side for an
    emergency account that holds Global Administrator. Only a custom role does not count: Conditional Access does not
    support it (Get-CAInvPolicyRoleKind).
    -Membership maps group ids to transitive member ids (Read-CAInvIdentityMembership). A group that is not in it is
    read with Get-CAInvGroupMemberSet. A group that cannot be read does not stop the others: a match in another group
    wins, and without a match the first read error is thrown as text.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $UserId,
        [hashtable] $Membership = @{}
    )
    $includeUsers = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @() | Where-Object { $_ })
    if ($includeUsers -contains 'All' -or $includeUsers -contains $UserId) { return $true }
    $unread = ''
    foreach ($roleId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ })) {
        $kind = Get-CAInvPolicyRoleKind -RoleId ([string]$roleId)
        if ($kind -eq 'BuiltIn') { return $true }
        if ($kind -eq 'Unknown' -and -not $unread) { $unread = "The definition of role $roleId could not be read, so it is not known whether the policy applies to its holders." }
    }
    foreach ($groupId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ })) {
        if ($Membership.ContainsKey($groupId)) {
            if ($UserId -in @($Membership[$groupId])) { return $true }
            continue
        }
        try { if ((Get-CAInvGroupMemberSet -GroupId $groupId).Ids.Contains($UserId)) { return $true } }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            if (-not $unread) { $unread = [string]$_.Exception.Message }
        }
    }
    if ($unread) { throw $unread }
    return $false
}

function Get-CAInvPolicyExcludedId {
    <#
    .SYNOPSIS
    The user ids that a policy excludes: excludeUsers, the transitive members of excludeGroups and the active holders
    of excludeRoles.
    .DESCRIPTION
    Returns Ids (a case-insensitive set) and Unread (the first read error as text, or ''). Each group and role is read
    in its own try, so one that cannot be read does not hide the others; the ids it would have added are missing, which
    is what Unread tells. Doubt (user id -> text) holds the holders of a role of which it is not known whether it is custom:
    a custom role excludes nobody. Ask Get-CAInvExclusionDoubt per user. Guest types (excludeGuestsOrExternalUsers) are not resolved.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Policy)
    $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unread = ''
    $doubt = [System.Collections.Hashtable]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeUsers' -Default @() | Where-Object { $_ })) { [void]$ids.Add([string]$id) }
    foreach ($groupId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeGroups' -Default @() | Where-Object { $_ })) {
        try { foreach ($member in @((Get-CAInvGroupMemberSet -GroupId ([string]$groupId)).Ids)) { [void]$ids.Add([string]$member) } }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            if (-not $unread) { $unread = [string]$_.Exception.Message }
        }
    }
    foreach ($roleId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ })) {
        $holders = Get-CAInvPolicyRoleHolder -RoleId ([string]$roleId)
        if ($holders.Error) { if (-not $unread) { $unread = $holders.Error }; continue }
        foreach ($holder in $holders.Set) {
            if ($holders.Doubt) { $doubt[[string]$holder] = "The definition of role $roleId could not be read, so it is not known whether the policy excludes its holders." }
            else { [void]$ids.Add([string]$holder) }
        }
    }
    [pscustomobject]@{ Ids = $ids; Unread = $unread; Doubt = $doubt }
}

function Get-CAInvExclusionDoubt {
    <#
    .SYNOPSIS
    Why it is not known whether a policy excludes a user that is not in Ids of Get-CAInvPolicyExcludedId, or ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Excluded, [Parameter(Mandatory)] [string] $UserId)
    if ($Excluded.Ids.Contains($UserId)) { return '' }
    if ($Excluded.Unread) { return [string]$Excluded.Unread }
    [string]$Excluded.Doubt[$UserId]
}

function Read-CAInvRoleInstance {
    <#
    .SYNOPSIS
    All active role assignments of the tenant, on every scope, grouped by role, read once per run.
    .DESCRIPTION
    Reads roleManagement/directory/roleAssignmentScheduleInstances, or roleAssignments in a tenant without PIM, and keeps
    them in the run store RoleHolders, key __instances. A failed read is kept for the run as well.
    .OUTPUTS
    A hashtable with ByRole (role definition id -> list of assignments with their principal) and Error (text or '').
    #>
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvRoleInstance'
    $store = Get-CAInvRunStore -Name RoleHolders
    if (-not $store.ContainsKey('__instances')) {
        try {
            $byRole = @{}
            $instances = @(if (Test-CAInvPimAvailable) { Read-CAInvGraph -Uri 'roleManagement/directory/roleAssignmentScheduleInstances' -QueryParameters @{ '$expand' = 'principal' } -ApiVersion v1.0 }
                else { Read-CAInvPlainRoleAssignment })
            foreach ($instance in $instances) {
                if (-not $instance) { continue }
                $role = [string](Get-CAInvProperty -InputObject $instance -Path 'roleDefinitionId' -Default '')
                if (-not $byRole.ContainsKey($role)) { $byRole[$role] = [System.Collections.Generic.List[object]]::new() }
                $byRole[$role].Add($instance)
            }
            $store['__instances'] = @{ ByRole = $byRole; Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store['__instances'] = @{ ByRole = @{}; Error = [string]$_.Exception.Message }
        }
    }
    $store['__instances']
}

function Get-CAInvRoleInstanceMember {
    <#
    .SYNOPSIS
    The user ids behind one role assignment: the user, or the transitive members of the group.
    .DESCRIPTION
    Service principals and agent principals give nothing. Throws when the group cannot be read or the type of the
    principal is unknown. -RoleId is only named in that error.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [object] $Instance, [Parameter(Mandatory)] [string] $RoleId)
    $principalId = [string](Get-CAInvProperty -InputObject $Instance -Path 'principalId' -Default '')
    switch ([string](Get-CAInvProperty -InputObject $Instance -Path 'principal.@odata.type' -Default '')) {
        '#microsoft.graph.user' { $principalId }
        '#microsoft.graph.group' { foreach ($member in @((Get-CAInvGroupMemberSet -GroupId $principalId).Ids)) { [string]$member } }
        '#microsoft.graph.servicePrincipal' { }
        # The PIM schedules return an agent identity with its own type; roleAssignments returns it as a service principal.
        '#microsoft.graph.agentIdentity' { }
        '#microsoft.graph.agentIdentityBlueprintPrincipal' { }
        # Learn: policies for users do not apply to the user account of an agent.
        '#microsoft.graph.agentUser' { }
        default { throw "The principal type of an assignment of role $RoleId could not be read." }
    }
}

function Get-CAInvRoleHolderIds {
    <#
    .SYNOPSIS
    Ids of the users that actively hold a directory role at tenant scope, with group principals expanded to their
    transitive members.
    .DESCRIPTION
    Conditional Access targets users actively assigned a role (Microsoft Learn), so eligible assignments that are
    not activated, administrative-unit scoped assignments and service principals are left out. Reads
    roleManagement/directory/roleAssignmentScheduleInstances, or roleAssignments in a tenant without PIM (no Entra ID P2
    or Governance), once per run (all active assignments, grouped by role,
    run store RoleHolders key __instances) instead of once per role; a failed read is kept for the run as well and
    throws on every call. Group members come from Get-CAInvGroupMemberSet, so a group is read once per run whatever
    reads it.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $RoleId)
    Write-CAInvTrace 'helper Get-CAInvRoleHolderIds'
    $store = Get-CAInvRunStore -Name RoleHolders
    $all = Read-CAInvRoleInstance
    if (-not $store.ContainsKey($RoleId)) {
        try {
            if ($all.Error) { throw $all.Error }
            $ids = [System.Collections.Generic.List[string]]::new()
            foreach ($instance in @($all.ByRole[$RoleId])) {
                if (-not $instance -or [string](Get-CAInvProperty -InputObject $instance -Path 'directoryScopeId' -Default '') -ne '/') { continue }
                foreach ($id in @(Get-CAInvRoleInstanceMember -Instance $instance -RoleId $RoleId)) { $ids.Add([string]$id) }
            }
            $store[$RoleId] = @{ Ids = @($ids | Where-Object { $_ } | Select-Object -Unique); Error = '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $store[$RoleId] = @{ Ids = @(); Error = [string]$_.Exception.Message }
        }
    }
    if ($store[$RoleId].Error) { throw "The active holders of role $RoleId could not be read: $($store[$RoleId].Error)" }
    @($store[$RoleId].Ids)
}

function Get-CAInvRoleName {
    # Display names for role template ids: the tenant's role definitions, else config/admin-roles.json, else the id.
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowNull()] [string[]] $Id)
    if (-not $script:CAInvRoleNameCache) {
        $cache = @{}
        try {
            foreach ($definition in @(Read-CAInvGraph -Uri 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -ApiVersion v1.0)) {
                $template = [string](Get-CAInvProperty -InputObject $definition -Path 'templateId' -Default '')
                $name = [string](Get-CAInvProperty -InputObject $definition -Path 'displayName' -Default '')
                if ($template -and $name) { $cache[$template] = $name }
            }
        }
        catch { Write-Verbose "Role names could not be read: $($_.Exception.Message)" }
        if ($cache.Count -gt 0) { $script:CAInvRoleNameCache = $cache }
        else {
            $known = Get-CAInvProperty -InputObject (Read-CAInvConfig -Name 'admin-roles') -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
            foreach ($property in @($known.PSObject.Properties)) { $cache[[string]$property.Value] = [string]$property.Name }
        }
        $names = $cache
    }
    else { $names = $script:CAInvRoleNameCache }
    $result = @{}
    foreach ($roleId in @($Id | Where-Object { $_ })) { $result[$roleId] = if ($names.ContainsKey($roleId)) { $names[$roleId] } else { $roleId } }
    $result
}

function Format-CAInvNameList {
    # "a, b and c" for the first three names, then how many more.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()] [string[]] $Names)
    $shown = @($Names | Select-Object -First 3)
    $text = if ($shown.Count -le 1) { [string]($shown -join '') } else { "$(@($shown | Select-Object -First ($shown.Count - 1)) -join ', ') and $($shown[-1])" }
    if ($Names.Count -gt 3) { $text = "$(@($shown) -join ', ') and $($Names.Count - 3) more" }
    $text
}

function Test-CAInvPolicyOnlyGuests {
    <#
    .SYNOPSIS
    True when the policy includes guests or external users and nobody else, so a change to it does not reach employees.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    Write-CAInvTrace 'helper Test-CAInvPolicyOnlyGuests'
    $users = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @() | Where-Object { $_ -and $_ -ne 'None' })
    $others = @($users | Where-Object { $_ -ne 'GuestsOrExternalUsers' }) +
        @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ }) +
        @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ })
    $types = Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default ''
    $others.Count -eq 0 -and ($users.Count -gt 0 -or -not [string]::IsNullOrEmpty([string]$types))
}

function Get-CAInvPolicyTarget {
    <#
    .SYNOPSIS
    Where a policy applies, read before its conditions and controls: Kind, All and LeavesOut.
    .DESCRIPTION
    Kind is Apps (resources by name, all of them or an application filter), Action (only a user action), Context (only an
    authentication context), None (target None, so no sign-in meets the policy) or Unknown (nothing this pack knows).
    All is true for all resources. LeavesOut is true when apps are excluded by name or by an application filter.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [object] $Policy)
    $list = @{}
    foreach ($name in 'includeApplications', 'excludeApplications', 'includeUserActions', 'includeAuthenticationContextClassReferences') {
        $list[$name] = @(Get-CAInvProperty -InputObject $Policy -Path "conditions.applications.$name" -Default @() | Where-Object { $_ })
    }
    $apps = $list['includeApplications']
    $filter = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.mode' -Default '')
    $kind = if (@($apps | Where-Object { $_ -ne 'None' }).Count -gt 0 -or $filter -notin '', 'exclude') { 'Apps' }
        elseif ($list['includeUserActions'].Count -gt 0) { 'Action' }
        elseif ($list['includeAuthenticationContextClassReferences'].Count -gt 0) { 'Context' }
        elseif ($apps.Count -gt 0) { 'None' }
        else { 'Unknown' }
    [pscustomobject]@{ Kind = $kind; All = $apps -contains 'All'; LeavesOut = $list['excludeApplications'].Count -gt 0 -or (Test-CAInvPolicyFiltersAppsOut $Policy) }
}

function Test-CAInvPolicyOnlyStepUp {
    <#
    .SYNOPSIS
    True when the policy targets only an authentication context, so a normal sign-in never meets it.
    .DESCRIPTION
    Learn (developer guide to authentication context): such a policy applies when an app or action asks for the context,
    for example a SharePoint site, a role activation in PIM or a protected action. When no policy applies to the user, the
    context is granted without a control. So excluding a user or platform from it opens the step instead of closing it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    (Get-CAInvPolicyTarget -Policy $Policy).Kind -eq 'Context'
}

function Test-CAInvPolicyNoTarget {
    # True when a policy targets None and nothing else, so it applies to no sign-in. A target that is missing is not proof.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    (Get-CAInvPolicyTarget -Policy $Policy).Kind -eq 'None'
}

function Test-CAInvPolicyMayIncludeApplication {
    <#
    .SYNOPSIS
    True when only an application filter decides whether the policy applies to this application, so the policy does not show it.
    .DESCRIPTION
    A filter in exclude mode can leave out an app that the policy targets. A filter in include mode can add an app that the policy
    does not name, except one that it excludes by name. When What If knows it, nothing is hidden: Test-CAInvPolicyIncludesApplication
    then gives the answer.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy, [Parameter(Mandatory)] [string] $Application)
    $mode = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.mode' -Default '')
    if ($mode -and (Get-CAInvPolicyApplicationAnswer -Policy $Policy -Application $Application)) { return $false }
    if (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application $Application) { return Test-CAInvPolicyFiltersAppsOut $Policy }
    # A mode that this pack does not know can add apps as well.
    if ($mode -in '', 'exclude') { return $false }
    $out = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.excludeApplications' -Default @())
    $out -notcontains $Application -and @(Get-CAInvApplicationGroup -Application $Application | Where-Object { $_ -in $out }).Count -eq 0
}

function Get-CAInvApplicationGroupReach {
    <#
    .SYNOPSIS
    Which apps of a group (Microsoft Admin Portals or the Windows Azure Service Management API) each policy is for.
    .DESCRIPTION
    A policy can be for a group and still leave out one of its apps: by name, through another group such as Office 365, or with an
    application filter. So a check about a group has to look at every known app of it. An app that no policy holds is a gap.
    With -Sure a policy does not count for an app when only its application filter decides about it. When those filters have the
    same rule, the app comes twice: with the policies that add the apps of the rule, and with the ones that leave them out.
    .OUTPUTS
    Whole (the policies that hold every known app), Slices (one per app, for Get-CAInvUserCoverage; empty when every policy is
    whole or an app is open), Open (the names of the apps that no policy holds), Unsure (the policies of which only an application
    filter decides about an app) and Without (policy id -> the names of the apps that it does not hold).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies, [Parameter(Mandatory)] [string] $Group, [switch] $Sure)
    Write-CAInvTrace 'helper Get-CAInvApplicationGroupReach'
    $Policies = @($Policies | Where-Object { $_ })
    $entry = (Read-CAInvApplicationGroup)[$Group]
    # The id of the Windows Azure Service Management API is an app itself: Azure Resource Manager.
    $apps = @(if ($Group -ne 'MicrosoftAdminPortals') { [pscustomobject]@{ id = $Group; name = 'Azure Resource Manager' } }; $entry.apps)
    $without = @{}
    $unsure = [System.Collections.Generic.List[object]]::new()
    $slices = @(foreach ($app in $apps) {
            $byFilter = [System.Collections.Generic.List[object]]::new()
            $here = @(foreach ($policy in $Policies) {
                    $hidden = Test-CAInvPolicyMayIncludeApplication -Policy $policy -Application $app.id
                    if ($hidden) { $byFilter.Add($policy); if ($policy -notin $unsure) { $unsure.Add($policy) } }
                    if ($(if ($hidden) { -not $Sure } else { Test-CAInvPolicyIncludesApplication -Policy $policy -Application $app.id })) { $policy }
                    else { $without[[string]$policy.id] = @(@($without[[string]$policy.id] | Where-Object { $_ }) + [string]$app.name) }
                })
            if ($Sure -and @($byFilter | ForEach-Object { ([string](Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.applicationFilter.rule' -Default '')).Trim() } | Select-Object -Unique).Count -eq 1) {
                foreach ($mode in 'include', 'exclude') {
                    [pscustomobject]@{ Platform = [string]$app.name; Policies = $here + @($byFilter | Where-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.applicationFilter.mode' -Default '') -eq $mode }); Doubt = '' }
                }
            }
            else { [pscustomobject]@{ Platform = [string]$app.name; Policies = $here; Doubt = '' } }
        })
    $open = @($slices | Where-Object { $_.Policies.Count -eq 0 } | ForEach-Object Platform | Select-Object -Unique)
    [pscustomobject]@{
        Whole = @($Policies | Where-Object { -not $without.ContainsKey([string]$_.id) })
        Slices = @(if ($open.Count -eq 0 -and $without.Count -gt 0) { $slices })
        Open = $open; Unsure = $unsure.ToArray(); Without = $without
    }
}

function Test-CAInvPolicyReachesGroup {
    # Whether a policy is for at least one known app of a group. With -OrFilter also when its application filter may add one.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy, [Parameter(Mandatory)] [string] $Group, [switch] $OrFilter)
    foreach ($app in @(@($Group | Where-Object { $_ -ne 'MicrosoftAdminPortals' }) + @(Get-CAInvApplicationMember -Group $Group))) {
        if ((Test-CAInvPolicyIncludesApplication -Policy $Policy -Application $app) -or ($OrFilter -and (Test-CAInvPolicyMayIncludeApplication -Policy $Policy -Application $app))) { return $true }
    }
    $false
}

function Complete-CAInvAppFilterReview {
    <#
    .SYNOPSIS
    Investigate: the result rests on policies with an application filter, and What If did not say which apps it matches.
    .DESCRIPTION
    Learn (filter for applications): the filter matches the custom security attributes of an app when somebody signs in. The
    pack does not read those attributes, because that needs another permission: it asks What If (Get-CAInvWhatIfAnswer).
    -Lead completes "Every user needs MFA for Azure management, but only if ...". -Resource names the apps a person has to look at.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object[]] $Policy,
        [Parameter(Mandatory)] [string] $Lead,
        [Parameter(Mandatory)] [string] $Resource,
        [AllowNull()] [object[]] $PolicyTable,
        [AllowNull()] [object[]] $Table,
        [System.Collections.IDictionary] $Fact = ([ordered]@{}),
        [string] $Expected,
        [AllowNull()] [object[]] $Evidence,
        [System.Collections.IDictionary] $Link
    )
    Write-CAInvTrace "app filter review policies=$($Policy.Count)"
    $names = Format-CAInvFixName @($Policy | ForEach-Object displayName)
    foreach ($item in $Policy) { $Fact["Filter of $($item.displayName)"] = Format-CAInvAppFilter -Policy $item }
    $Fact['What If'] = Get-CAInvWhatIfNote
    if (-not $Fact['What If']) { $Fact['What If'] = 'What If gave no clear answer for all of these apps. The pack does not ask it about a policy for only older clients.' }
    $fix = Format-CAInvFix -Goal "check that the application filter of $names keeps $Resource in the policy." -Steps @(
        "Go to **Entra ID** > **Conditional Access** > **Policies** > **What If**. Choose a user, $Resource, a device platform and **Browser**, and select **What If**."
        "$names is under **Policies that will not apply**, with the application as the reason: change the filter in it, under **Target resources**."
        'Every app is in the policy: nothing is wrong. The result stays Investigate as long as the pack itself gets no clear answer from What If; the line **What If** says why. A policy without an application filter for these apps gives a result that needs no person.'
    ) -Link $Link
    Complete-CAInvTest -Investigate -Undecided -Summary "$Lead, but only if an application filter keeps $Resource in the policy. The $(if ($Policy.Count -eq 1) { 'policy does' } else { 'policies do' }) not show which apps the filter matches." -PolicyTable $PolicyTable -Table $Table -MaxRows 60 -Fact $Fact -Expected $Expected -AffectedObjects $Policy -AffectedObjectType ConditionalAccess -Evidence $Evidence -Fix $fix
}

function Format-CAInvAppFilter {
    # What the application filter of a policy does, as a sentence for a fact.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Policy)
    $does = switch ([string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.mode' -Default '')) { 'include' { 'Adds' } 'exclude' { 'Leaves out' } default { 'Leaves out or adds' } }
    "$does apps with $([string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.rule' -Default 'a filter that Graph does not show'))."
}

function Complete-CAInvIntervalReview {
    <#
    .SYNOPSIS
    Investigate: the result rests on policies with a sign-in frequency of which this pack does not know the interval.
    .DESCRIPTION
    Microsoft can add an interval, such as Every time strict (preview). Graph then does not say how long it is, so a person looks.
    -Lead completes "It is not known whether ...". -Limit is the value the check asks for, as the portal names it.
    -FilterPolicy are the policies of which an application filter decides as well, and -Resource the app it is about.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object[]] $Policy,
        [Parameter(Mandatory)] [string] $Lead,
        [Parameter(Mandatory)] [string] $Limit,
        [AllowNull()] [AllowEmptyCollection()] [object[]] $FilterPolicy = @(),
        [string] $Resource,
        [AllowNull()] [object[]] $PolicyTable,
        [AllowNull()] [object[]] $Table,
        [System.Collections.IDictionary] $Fact = ([ordered]@{}),
        [string] $Expected,
        [AllowNull()] [object[]] $Evidence,
        [System.Collections.IDictionary] $Link
    )
    Write-CAInvTrace "interval review policies=$($Policy.Count)"
    $names = Format-CAInvFixName @($Policy | ForEach-Object displayName)
    $filters = @($FilterPolicy | Where-Object { $_ })
    foreach ($item in $filters) { $Fact["Filter of $($item.displayName)"] = Format-CAInvAppFilter -Policy $item }
    $filterNames = if ($filters.Count -gt 0) { Format-CAInvFixName @($filters | ForEach-Object displayName) }
    $fix = Format-CAInvFix -Goal "check the sign-in frequency of $names$(if ($filters.Count -gt 0) { ", and the application filter of $filterNames" })." -Steps @(
        'Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
        "Look at **Session** > **Sign-in frequency**. At least as strict as the value below: nothing is wrong$(if ($filters.Count -gt 0) { ' with the frequency' }). The result stays Investigate until this check knows the interval."
        'Less strict: set the value below and save.'
        if ($filters.Count -gt 0) { "The application filter of $filterNames also has to keep $Resource in the policy. Compare the line **Filter of** with the **Custom security attributes** of the app under **Enterprise apps**. This needs the role **Attribute Assignment Reader**." }
    ) -Settings ([ordered]@{ 'Sign-in frequency' = $Limit }) -Link $Link
    Complete-CAInvTest -Investigate -Undecided -Summary "It is not known whether $($Lead): $names $(if ($Policy.Count -eq 1) { 'sets' } else { 'set' }) a sign-in frequency with an interval that this check does not know.$(if ($filters.Count -gt 0) { " An application filter also has to keep $Resource in the policy." })" -PolicyTable $PolicyTable -Table $Table -MaxRows 60 -Fact $Fact -Expected $Expected -AffectedObjects $Policy -AffectedObjectType ConditionalAccess -Evidence $Evidence -Fix $fix
}

function Get-CAInvPolicyTiming {
    <#
    .SYNOPSIS
    Whether these policies stop people Now, Later (all in report-only) or Mixed, with the number that is on.
    .DESCRIPTION
    The design judgement counts a report-only policy of the target set as on, but such a policy stops nobody yet.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policy)
    Write-CAInvTrace 'helper Get-CAInvPolicyTiming'
    $all = @($Policy | Where-Object { $_ })
    $on = @($all | Where-Object { (Test-CAInvPolicyEnabled $_) -and -not (Get-CAInvProperty -InputObject $_ -Path 'caiInvPromoted' -Default $false) }).Count
    [pscustomobject]@{ When = $(if ($on -eq 0) { 'Later' } elseif ($on -eq $all.Count) { 'Now' } else { 'Mixed' }); On = $on; Once = $(if ($all.Count -eq 1) { 'once it is on' } else { 'once they are on' }) }
}

function Get-CAInvStepUpNote {
    <#
    .SYNOPSIS
    The line that says which of these policies do not affect a normal sign-in, because they target None or only an
    authentication context; empty when there is none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policy)
    Write-CAInvTrace 'helper Get-CAInvStepUpNote'
    $none = @($Policy | Where-Object { $_ -and (Test-CAInvPolicyNoTarget $_) } | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique)
    $names = @($Policy | Where-Object { $_ -and (Test-CAInvPolicyOnlyStepUp $_) } | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique)
    @(
        if ($none.Count -gt 0) { "$(Format-CAInvFixName $none) $(if ($none.Count -eq 1) { 'targets' } else { 'target' }) no resource (None), so no sign-in meets $(if ($none.Count -eq 1) { 'it' } else { 'them' })." }
        if ($names.Count -gt 0) { "$(Format-CAInvFixName $names) $(if ($names.Count -eq 1) { 'applies' } else { 'apply' }) only when an app or action asks for the authentication context, such as a SharePoint site or a role activation. A normal sign-in is not affected." }
    ) -join ' '
}

function Get-CAInvPolicyLimitNote {
    <#
    .SYNOPSIS
    The line that says which of these policies apply to only part of the sign-ins, and to which part; empty when there is none.
    .DESCRIPTION
    A result that says that a policy stops someone uses it: with a condition, a user action or chosen apps, it does so only there.
    -Allow names the conditions that the result already shows, as in Get-CAInvPolicyNarrowing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policy, [string[]] $Allow = @())
    Write-CAInvTrace 'helper Get-CAInvPolicyLimitNote'
    $parts = @(foreach ($item in @($Policy | Where-Object { $_ })) {
            $limits = @(
                $apps = @(Get-CAInvProperty -InputObject $item -Path 'conditions.applications.includeApplications' -Default @() | Where-Object { $_ -and $_ -ne 'None' })
                if (@(Get-CAInvProperty -InputObject $item -Path 'conditions.applications.includeUserActions' -Default @() | Where-Object { $_ }).Count -gt 0) { 'a user action' }
                elseif ($apps -notcontains 'All' -and ($apps.Count -gt 0 -or [string](Get-CAInvProperty -InputObject $item -Path 'conditions.applications.applicationFilter.mode' -Default '') -eq 'include')) { 'chosen apps' }
                Get-CAInvPolicyNarrowing -Policy $item -Allow $Allow | ForEach-Object Label
            )
            if ($limits.Count -gt 0) { [pscustomobject]@{ Name = [string]$item.displayName; Limits = $limits -join ', ' } }
        })
    # Policies with the same limits share a line.
    @($parts | Group-Object Limits | ForEach-Object { "$(Format-CAInvFixName @($_.Group.Name)) (limited by $($_.Name))" }) -join '; '
}
