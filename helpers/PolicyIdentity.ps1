function Get-CAInvPolicyIdentity {
    <#
    .SYNOPSIS
    Whom a policy names: people, the user accounts of agents, and workload or agent identities.
    .DESCRIPTION
    Conditional Access keeps three kinds of identity apart (Microsoft Learn, agent-id, "Boundaries and limitations"): a policy
    for users never applies to the user account of an agent, and neither applies to a service principal or agent identity.
    Graph names the user accounts of agents as AllAgentIdUsers in conditions.users (Learn, disable-agent-identities) or in
    conditions.agents (Graph beta metadata), and the other identities in conditions.clientApplications.
    .OUTPUTS
    Known (false when Graph returned nothing about whom the policy is for), Include and Exclude (each with All, Users, Groups,
    Roles, Guests, AgentAll and Agents), UserFilter, AgentFilter and Workload (conditions.clientApplications, or $null
    when it names nothing). Guests holds one entry per type with the tenants it is limited to ('limited' and the tenant ids; empty for all tenants).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Policy)
    $users = Get-CAInvProperty -InputObject $Policy -Path 'conditions.users' -Default $null
    $agents = Get-CAInvProperty -InputObject $Policy -Path 'conditions.agents' -Default $null
    $apps = Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientApplications' -Default $null
    $guestTypes = 'internalGuest', 'b2bCollaborationGuest', 'b2bCollaborationMember', 'b2bDirectConnectUser', 'otherExternalUser', 'serviceProvider'
    $side = @{}
    foreach ($name in 'include', 'exclude') {
        $userValues = @(Get-CAInvScopeValue -Users $users -Name "$($name)Users")
        $agentValues = @(Get-CAInvScopeValue -Users $agents -Name "$($name)AgentUsers")
        $guests = [System.Collections.Generic.List[object]]::new()
        if ($userValues -contains 'GuestsOrExternalUsers') { foreach ($type in $guestTypes) { $guests.Add([pscustomobject]@{ Type = $type; Tenants = @() }) } }
        $tenants = Get-CAInvProperty -InputObject $users -Path "$($name)GuestsOrExternalUsers.externalTenants" -Default $null
        $limited = [string](Get-CAInvProperty -InputObject $tenants -Path 'membershipKind' -Default 'all') -notin 'all', ''
        $members = @(if ($limited) { 'limited'; Get-CAInvProperty -InputObject $tenants -Path 'members' -Default @() | Where-Object { $_ } | ForEach-Object { [string]$_ } })
        foreach ($type in ([string](Get-CAInvProperty -InputObject $users -Path "$($name)GuestsOrExternalUsers.guestOrExternalUserTypes" -Default '')) -split ',') {
            $type = $type.Trim()
            # A local guest has its home in this tenant, so a choice of external tenants does not limit it.
            if ($type -and $type -ne 'none') { $guests.Add([pscustomobject]@{ Type = $type; Tenants = @(if ($type -ne 'internalGuest') { $members }) }) }
        }
        $side[$name] = [pscustomobject]@{
            All = $userValues -contains 'All'
            Users = @($userValues | Where-Object { $_ -notin 'All', 'None', 'GuestsOrExternalUsers', 'AllAgentIdUsers' })
            Groups = @(Get-CAInvScopeValue -Users $users -Name "$($name)Groups")
            Roles = @(Get-CAInvScopeValue -Users $users -Name "$($name)Roles")
            Guests = $guests.ToArray()
            AgentAll = $userValues -contains 'AllAgentIdUsers' -or $agentValues -contains 'All' -or $agentValues -contains 'AllAgentIdUsers'
            Agents = @($agentValues | Where-Object { $_ -notin 'All', 'None', 'AllAgentIdUsers' })
        }
    }
    $named = @(foreach ($kind in 'ServicePrincipals', 'AgentIdServicePrincipals') { Get-CAInvScopeValue -Users $apps -Name "include$kind" | Where-Object { $_ -ne 'None' } })
    $filtered = @('servicePrincipalFilter', 'agentIdServicePrincipalFilter' | Where-Object { Get-CAInvProperty -InputObject $apps -Path "$_.rule" -Default '' })
    $workload = if ($named.Count + $filtered.Count -gt 0) { $apps } else { $null }
    $agentFilter = Get-CAInvPolicyFilterText -Filter (Get-CAInvProperty -InputObject $agents -Path 'agentFilter' -Default $null)
    $namesAgents = $side.include.AgentAll -or $side.include.Agents.Count -gt 0 -or [bool]$agentFilter
    [pscustomobject]@{
        Known = [bool]$users -or [bool]$workload -or $namesAgents
        Include = $side.include; Exclude = $side.exclude
        UserFilter = [bool](Get-CAInvProperty -InputObject $users -Path 'userFilter' -Default $null)
        AgentFilter = $agentFilter; Workload = $workload
    }
}

function Get-CAInvPolicyFilterText {
    # The mode and rule of a filter as one text to compare, or '' without a rule.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Filter)
    $rule = [string](Get-CAInvProperty -InputObject $Filter -Path 'rule' -Default '')
    if ($rule) { "$(Get-CAInvProperty -InputObject $Filter -Path 'mode' -Default 'include')|$rule" } else { '' }
}

function Test-CAInvGuestIncluded {
    # Whether a list of guest entries (Get-CAInvPolicyIdentity) holds every external user of -Guest.
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [object] $Guest, [AllowEmptyCollection()] [object[]] $In = @())
    foreach ($entry in @($In | Where-Object Type -eq $Guest.Type)) {
        if ($entry.Tenants.Count -eq 0) { return $true }
        if ($Guest.Tenants.Count -gt 0 -and @($Guest.Tenants | Where-Object { $_ -notin $entry.Tenants }).Count -eq 0) { return $true }
    }
    $false
}

function Get-CAInvPolicyReachesNobody {
    <#
    .SYNOPSIS
    Whether a policy applies to no user at all, judged by what it includes and excludes: Yes, No or Unknown.
    .DESCRIPTION
    Learn (concept-conditional-access-users-groups): None means that no users are selected, custom roles are not supported
    (Get-CAInvPolicyRoleKind), and the exclude action overrides the include action. So a policy reaches nobody when
    everything it includes is None, a custom or deleted role, or something that it also excludes. The members of groups and
    roles are not read: a policy for an empty group gives No. A policy for workload or agent identities reaches no user, so
    it gives Yes. A policy for the user accounts of agents gives No; with -People, which asks about people only, it gives Yes.
    Unknown means that it was not returned or could not be read: the user conditions, a role definition that decides, or
    which accounts belong to agents. Also when only the account of an agent that is named under users decides.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Policy, [switch] $People)
    $identity = Get-CAInvPolicyIdentity -Policy $Policy
    if (-not $identity.Known) { return 'Unknown' }
    $in = $identity.Include
    $out = $identity.Exclude
    if ($in.All -or @($in.Groups | Where-Object { $_ -notin $out.Groups }).Count -gt 0) { return 'No' }
    if (@($in.Guests | Where-Object { -not (Test-CAInvGuestIncluded -Guest $_ -In $out.Guests) }).Count -gt 0) { return 'No' }
    if (-not $People -and -not $out.AgentAll -and ($in.AgentAll -or $identity.AgentFilter -or @($in.Agents | Where-Object { $_ -notin $out.Agents -and $_ -notin $out.Users }).Count -gt 0)) { return 'No' }
    $doubt = $identity.UserFilter
    # An agent named under agents and excluded under users: see below.
    if (-not $People -and -not $out.AgentAll -and @($in.Agents | Where-Object { $_ -notin $out.Agents }).Count -gt 0) { $doubt = $true }
    foreach ($id in @($in.Users | Where-Object { $_ -notin $out.Users -and $_ -notin $out.Agents })) {
        # Learn: a choice under Users does not apply to the account of an agent. How Graph returns a choice of single agents is not
        # documented, so whether such an account named here counts is not known.
        $kind = Get-CAInvAccountKind -UserId $id
        if ($kind -eq 'User') { return 'No' }
        if ($kind -eq 'Unknown' -or (-not $People -and -not $out.AgentAll)) { $doubt = $true }
    }
    $kinds = @($in.Roles | Where-Object { $_ -notin $out.Roles } | ForEach-Object { Get-CAInvPolicyRoleKind -RoleId $_ })
    if ($kinds -contains 'BuiltIn') { 'No' } elseif ($doubt -or $kinds -contains 'Unknown') { 'Unknown' } else { 'Yes' }
}

function Test-CAInvPolicyCoversIdentity {
    <#
    .SYNOPSIS
    Whether -Other applies to everyone -Policy applies to, judged by what both name: Yes, No or Unknown.
    .DESCRIPTION
    People, the user accounts of agents, and workload or agent identities are compared apart, because a policy for one kind
    never applies to another (Get-CAInvPolicyIdentity). Members of groups and holders of roles are not read, so a user who is in a
    group that the other policy names does not count as the same, and an exclusion that only the other policy has counts as
    a difference when it can remove anyone. A custom or deleted role includes and excludes nobody. Unknown means that something
    that was not returned or could not be read decides.
    Learn says that a choice under Users does not apply to the account of an agent, but Graph does not document how it returns a
    choice of single agents. So an agent named under users is judged both ways, and a different answer gives Unknown.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Other, [Parameter(Mandatory)] [object] $Policy)
    $answer = Test-CAInvIdentityCovered -Other $Other -Policy $Policy -UsersNameAgents $true
    if ($answer -eq 'Unknown' -or $answer -eq (Test-CAInvIdentityCovered -Other $Other -Policy $Policy -UsersNameAgents $false)) { $answer } else { 'Unknown' }
}

function Test-CAInvIdentityCovered {
    # Test-CAInvPolicyCoversIdentity for one reading of an agent named under users: it counts (-UsersNameAgents) or it does not.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Other, [Parameter(Mandatory)] [object] $Policy, [Parameter(Mandatory)] [bool] $UsersNameAgents)
    $wide = Get-CAInvPolicyIdentity -Policy $Other
    $own = Get-CAInvPolicyIdentity -Policy $Policy
    if (-not $wide.Known -or -not $own.Known) { return 'Unknown' }
    $workload = if ($own.Workload) { Test-CAInvWorkloadCovered -Other $wide.Workload -Policy $own.Workload } else { 'Yes' }
    if ($workload -eq 'No') { return 'No' }

    $doubt = $workload -eq 'Unknown'
    # The accounts of agents that each side names.
    $agents = @{}
    foreach ($side in @{ Name = 'own'; Of = $own }, @{ Name = 'wide'; Of = $wide }) {
        foreach ($list in 'Include', 'Exclude') { $agents["$($side.Name)$list"] = @($side.Of.$list.Agents) + @(if ($UsersNameAgents) { $side.Of.$list.Users }) }
    }
    $ownOut = @($own.Exclude.Users) + @($own.Exclude.Agents)
    $wideOut = @($wide.Exclude.Users) + @($wide.Exclude.Agents)
    $wideIn = @($wide.Include.Users) + @($wide.Include.Agents)
    $wideAgents = $wide.Include.AgentAll -and -not $wide.AgentFilter
    # Exclusions that only the other policy has. A group, role or guest type can hold any person.
    $extraUsers = @($wideOut | Where-Object { $_ -notin $ownOut -and $_ -notin $wide.Exclude.Agents })
    $extraGroups = @($wide.Exclude.Groups | Where-Object { $_ -notin $own.Exclude.Groups })
    $extraGuests = @($wide.Exclude.Guests | Where-Object { -not (Test-CAInvGuestIncluded -Guest $_ -In $own.Exclude.Guests) })
    $extraRoles = @($wide.Exclude.Roles | Where-Object { $_ -notin $own.Exclude.Roles } | ForEach-Object { Get-CAInvPolicyRoleKind -RoleId $_ })
    $removes = if ($extraGroups.Count + $extraGuests.Count -gt 0 -or $extraRoles -contains 'BuiltIn') { 'Yes' } elseif ($extraRoles -contains 'Unknown') { 'Unknown' } else { 'No' }

    # Named accounts, one by one: a person or the account of an agent.
    foreach ($id in @(@($own.Include.Users) + @($own.Include.Agents) | Sort-Object -Unique)) {
        $asPerson = if ($id -in $ownOut) { @($true) } elseif ($id -in $wideOut -or $removes -eq 'Yes' -or ($id -notin $wideIn -and -not $wide.Include.All)) { @($false) } elseif ($removes -eq 'Unknown') { @($true, $false) } else { @($true) }
        $asAgent = @($own.Exclude.AgentAll -or $id -notin $agents.ownInclude -or $id -in $agents.ownExclude -or
            ($id -notin $agents.wideExclude -and -not $wide.Exclude.AgentAll -and ($id -in $agents.wideInclude -or $wideAgents)))
        # Which of the two it is only matters when the answers differ.
        $kind = if ($id -in $own.Include.Agents) { 'Agent' } elseif ("$asPerson" -eq "$asAgent") { 'User' } else { Get-CAInvAccountKind -UserId $id }
        $answers = @(if ($kind -ne 'Agent') { $asPerson }; if ($kind -ne 'User') { $asAgent })
        if ($answers -notcontains $true) { return 'No' }
        if ($answers -contains $false) { $doubt = $true }
    }

    # The user accounts of agents, by all or by a filter.
    $maybeAgents = [System.Collections.Generic.List[string]]::new()
    if (-not $own.Exclude.AgentAll -and ($own.Include.AgentAll -or $own.AgentFilter)) {
        if ($wide.Exclude.AgentAll) { return 'No' }
        if (-not $wideAgents -and -not ($own.AgentFilter -and $wide.AgentFilter -eq $own.AgentFilter)) { return 'No' }
        foreach ($id in @($agents.wideExclude | Where-Object { $_ -notin $agents.ownExclude })) {
            $kind = if ($id -in $wide.Exclude.Agents) { 'Agent' } else { Get-CAInvAccountKind -UserId $id }
            if ($kind -eq 'Agent') { return 'No' }
            if ($kind -eq 'Unknown') { $doubt = $true; $maybeAgents.Add($id) }
        }
    }

    # People by all users, group, role or guest type.
    $broad = $own.Include.All -or @($own.Include.Groups | Where-Object { $_ -notin $own.Exclude.Groups }).Count -gt 0
    $guests = @($own.Include.Guests | Where-Object { -not (Test-CAInvGuestIncluded -Guest $_ -In $own.Exclude.Guests) })
    $roles = @($own.Include.Roles | Where-Object { $_ -notin $own.Exclude.Roles })
    if (-not $wide.Include.All) {
        if ($own.Include.All) { return 'No' }
        if (@($own.Include.Groups | Where-Object { $_ -notin $own.Exclude.Groups -and $_ -notin $wide.Include.Groups }).Count -gt 0) { return 'No' }
        if (@($guests | Where-Object { -not (Test-CAInvGuestIncluded -Guest $_ -In $wide.Include.Guests) }).Count -gt 0) { return 'No' }
        $kinds = @($roles | Where-Object { $_ -notin $wide.Include.Roles } | ForEach-Object { Get-CAInvPolicyRoleKind -RoleId $_ })
        if ($kinds -contains 'BuiltIn') { return 'No' }
        if ($kinds -contains 'Unknown') { $doubt = $true }
    }
    if ($removes -ne 'No' -or $extraUsers.Count -gt 0) {
        # Whether the policy can apply to people through a group, guest type or role: a custom role does not.
        $reach = if ($broad -or $guests.Count -gt 0) { 'Yes' }
            else {
                $kinds = @($roles | ForEach-Object { Get-CAInvPolicyRoleKind -RoleId $_ })
                if ($kinds -contains 'BuiltIn') { 'Yes' } elseif ($kinds -contains 'Unknown') { 'Unknown' } else { 'No' }
            }
        # A policy for guest types only is not touched by the exclusion of another guest type. A custom or deleted role adds nobody.
        $roleKinds = @($roles | ForEach-Object { Get-CAInvPolicyRoleKind -RoleId $_ })
        if (-not $broad -and $roleKinds -notcontains 'BuiltIn' -and $extraGroups.Count -eq 0 -and $extraRoles -notcontains 'BuiltIn' -and @($extraGuests | Where-Object { $_.Type -in $guests.Type }).Count -eq 0) {
            $removes = if ($extraRoles -contains 'Unknown' -or ($removes -eq 'Yes' -and $roleKinds -contains 'Unknown')) { 'Unknown' } else { 'No' }
        }
        if ($reach -ne 'No') {
            # An account that either kind of the policy would lose is a difference, whichever of the two it is.
            $hits = @($removes; foreach ($id in $extraUsers) { switch (Get-CAInvAccountKind -UserId $id) { 'User' { 'Yes' } 'Unknown' { if ($id -in $maybeAgents) { 'Yes' } else { 'Unknown' } } } })
            if ($hits -contains 'Yes') { if ($reach -eq 'Yes') { return 'No' }; $doubt = $true }
            elseif ($hits -contains 'Unknown') { $doubt = $true }
        }
    }
    if ($doubt) { 'Unknown' } else { 'Yes' }
}

function Test-CAInvWorkloadCovered {
    # Whether the workload and agent identities of -Policy are all in -Other (both conditions.clientApplications): Yes, No or
    # Unknown. How a filter combines with named identities is not documented, so a filter counts as the same only when both
    # policies have it. A named agent identity can be a blueprint, which stands for every agent made from it (Learn, agent-id).
    # Blueprints are not read, so two different agent identities may or may not overlap.
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Other, [Parameter(Mandatory)] [object] $Policy)
    $answer = 'Yes'
    foreach ($kind in @{ Name = 'ServicePrincipals'; All = 'ServicePrincipalsInMyTenant'; Filter = 'servicePrincipalFilter' }, @{ Name = 'AgentIdServicePrincipals'; All = 'All'; Filter = 'agentIdServicePrincipalFilter' }) {
        $wideFilter = Get-CAInvPolicyFilterText -Filter (Get-CAInvProperty -InputObject $Other -Path $kind.Filter -Default $null)
        $ownFilter = Get-CAInvPolicyFilterText -Filter (Get-CAInvProperty -InputObject $Policy -Path $kind.Filter -Default $null)
        $ownOut = @(Get-CAInvScopeValue -Users $Policy -Name "exclude$($kind.Name)")
        $ownIds = @(Get-CAInvScopeValue -Users $Policy -Name "include$($kind.Name)" | Where-Object { $_ -ne 'None' -and $_ -notin $ownOut })
        if ($ownIds.Count -eq 0 -and -not $ownFilter) { continue }
        $wideIds = @(Get-CAInvScopeValue -Users $Other -Name "include$($kind.Name)" | Where-Object { $_ -ne 'None' })
        if ($wideFilter -and $wideFilter -ne $ownFilter) { return 'No' }
        # Only named agent identities can overlap through a blueprint.
        $named = -not $ownFilter -and $kind.All -notin $ownIds
        $blueprint = $named -and $kind.Name -eq 'AgentIdServicePrincipals'
        if ($kind.All -notin $wideIds) {
            if ($wideFilter -ne $ownFilter) { return 'No' }
            if (@($ownIds | Where-Object { $_ -notin $wideIds }).Count -gt 0) { if ($blueprint -and $wideIds.Count -gt 0) { $answer = 'Unknown' } else { return 'No' } }
        }
        $extra = @(Get-CAInvScopeValue -Users $Other -Name "exclude$($kind.Name)" | Where-Object { $_ -ne 'None' -and $_ -notin $ownOut })
        if (@($extra | Where-Object { -not $named -or $_ -in $ownIds }).Count -gt 0) { return 'No' }
        # The exclusion of another service principal changes nothing for the named ones.
        if ($extra.Count -gt 0 -and $blueprint) { $answer = 'Unknown' }
    }
    $answer
}
