function Test-CAInvPolicyEnabled {
    # Only enabled policies enforce. Report-only (enabledForReportingButNotEnforced) and disabled never count.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    return [string](Get-CAInvProperty -InputObject $Policy -Path 'state' -Default '') -eq 'enabled'
}

function Get-CAInvPolicyControl {
    <#
    .SYNOPSIS
    Every control a policy asks for under Grant, also one this pack does not know: the one list that all checks use.
    .DESCRIPTION
    Built-in controls by name and 'authenticationStrength'. Terms of use and custom controls as 'termsOfUse=<id>' and
    'customAuthenticationFactors=<name>', because an admin chooses the name of a custom control and it can be 'mfa'. A property
    that Microsoft adds later is returned as 'grantControls.<name>=<value>', so it is seen as another way to meet the grant.
    A strength that Microsoft marks as one factor (requirementsSatisfied 'none', for example only a QR code) is returned as
    'authenticationStrength=<id>': it is a way in, but no proof of MFA.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object] $Policy)
    $grant = Get-CAInvProperty -InputObject $Policy -Path 'grantControls' -Default $null
    if ($null -eq $grant) { return }
    foreach ($value in @(Get-CAInvProperty -InputObject $grant -Path 'builtInControls' -Default @() | Where-Object { $_ })) { [string]$value }
    foreach ($name in 'termsOfUse', 'customAuthenticationFactors') {
        foreach ($value in @(Get-CAInvProperty -InputObject $grant -Path $name -Default @() | Where-Object { $_ })) { "$name=$value" }
    }
    $strength = [string](Get-CAInvProperty -InputObject $grant -Path 'authenticationStrength.id' -Default '')
    if ($strength) { if ([string](Get-CAInvProperty -InputObject $grant -Path 'authenticationStrength.requirementsSatisfied' -Default '') -notin '', 'mfa') { "authenticationStrength=$strength" } else { 'authenticationStrength' } }
    $names = if ($grant -is [System.Collections.IDictionary]) { @($grant.Keys) } else { @($grant.PSObject.Properties.Name) }
    foreach ($name in $names) {
        if ($name -in 'operator', 'builtInControls', 'termsOfUse', 'customAuthenticationFactors' -or $name -like '*@odata*') { continue }
        # A strength without an id is something this pack cannot judge, so it is no proof of a strength.
        if ($name -eq 'authenticationStrength' -and $strength) { continue }
        $value = Get-CAInvProperty -InputObject $grant -Path $name -Default $null
        if (Test-CAInvConditionSet -Value $value) { "grantControls.$name=$(ConvertTo-Json -InputObject $value -Depth 9 -Compress)" }
    }
}

function Test-CAInvPolicyRequiresControl {
    <#
    .SYNOPSIS
    True when nobody meets the grant of this policy without one of these controls: the one rule for every check.
    .DESCRIPTION
    With 'Require all the selected controls' one of them among the chosen controls is enough. With 'Require one of the selected
    controls' every chosen control is a way in, so all of them have to be in -Control. Terms of use, a custom control, or a
    control or operator this pack does not know, is a way in as well.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy, [Parameter(Mandatory)] [string[]] $Control)
    $chosen = @(Get-CAInvPolicyControl -Policy $Policy)
    $wanted = @($chosen | Where-Object { $_ -in $Control })
    if ($wanted.Count -eq 0) { return $false }
    [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default '') -eq 'AND' -or $wanted.Count -eq $chosen.Count
}

function Test-CAInvPolicyRequiresMfa {
    <#
    .SYNOPSIS
    True when the grant controls always require MFA or an authentication strength (Test-CAInvPolicyRequiresControl).
    .DESCRIPTION
    Learn (Custom controls): a custom control cannot satisfy an MFA claim. Learn (authenticationStrengthPolicy): a strength does
    so only when requirementsSatisfied is not 'none'. Block is not MFA: use Test-CAInvPolicyBlocks for that.
    With -PhishingResistant only an authentication strength counts, and its id must be in -StrengthIds.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [switch] $PhishingResistant,
        [string[]] $StrengthIds = @()
    )
    $strength = Test-CAInvPolicyRequiresControl -Policy $Policy -Control 'authenticationStrength'
    if ($PhishingResistant) { return $strength -and [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.authenticationStrength.id' -Default '') -in $StrengthIds }
    $strength -or (Test-CAInvPolicyRequiresControl -Policy $Policy -Control 'mfa')
}

function Test-CAInvPolicyBlocks {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    return @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @()) -contains 'block'
}

function Get-CAInvSignInFrequencyHour {
    <#
    .SYNOPSIS
    The sign-in frequency of a policy in hours: 0 for every time, $null when there is none, it is off or it cannot be read.
    Also $null for an interval this pack does not know: the number next to it then says nothing.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Policy)
    if (-not (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false)) { return $null }
    $interval = [string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '')
    if ($interval -eq 'everyTime') { return 0 }
    if ($interval -notin '', 'timeBased') { return $null }
    $number = 0.0
    if (-not [double]::TryParse([string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.value' ''), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) { return $null }
    switch ([string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.type' '')) {
        'hours' { return $number }
        'days' { return $number * 24 }
    }
    $null
}

function Test-CAInvPolicyWeakStrength {
    <#
    .SYNOPSIS
    True when the policy asks for an authentication strength that does not grant the MFA claim (requirementsSatisfied is not mfa).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    @(Get-CAInvPolicyControl -Policy $Policy | Where-Object { $_ -like 'authenticationStrength=*' }).Count -gt 0
}

function Get-CAInvWeakStrengthNote {
    <#
    .SYNOPSIS
    Names the policies of which the authentication strength is not MFA, as a sentence for a fact; '' when there are none.
    With -Step the step for How to fix. Learn (authentication strengths): MFA and a strength cannot be used together in one policy.
    -Other is the sentence for a policy that also accepts another control, because MFA next to it proves nothing either.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [switch] $Step,
        [string] $Other = 'Clear the other controls that are chosen, or choose **Require all the selected controls**.'
    )
    $found = @($Policies | Where-Object { $_ -and (Test-CAInvPolicyWeakStrength -Policy $_) -and -not (Test-CAInvPolicyRequiresMfa -Policy $_) })
    $weak = @($found | ForEach-Object { [string]$_.displayName } | Select-Object -Unique)
    if ($weak.Count -eq 0) { return '' }
    $names = Format-CAInvFixName $weak
    if ($Step) {
        $choice = @($found | Where-Object { -not (Test-CAInvPolicyRequiresControl -Policy $_ -Control @(Get-CAInvPolicyControl -Policy $_ | Where-Object { $_ -like 'authenticationStrength=*' })) }).Count -gt 0
        return "In $names, under **Grant**, clear **Require authentication strength**: the strength that is chosen is not MFA. Then select **Require multifactor authentication**, or a strength that is MFA.$(if ($choice) { " $Other" })"
    }
    "$names $(if ($weak.Count -eq 1) { 'asks' } else { 'ask' }) for an authentication strength that is not MFA, so $(if ($weak.Count -eq 1) { 'it does' } else { 'they do' }) not count."
}

function Test-CAInvSignInFrequencyKnown {
    <#
    .SYNOPSIS
    False when the policy sets a sign-in frequency with an interval that this pack does not know, so nobody can say how long it is.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    -not (Get-CAInvProperty $Policy 'sessionControls.signInFrequency.isEnabled' $false) -or
        [string](Get-CAInvProperty $Policy 'sessionControls.signInFrequency.frequencyInterval' '') -in '', 'timeBased', 'everyTime'
}

function Test-CAInvPolicyModernClients {
    <#
    .SYNOPSIS
    True when the policy applies to all modern sign-ins: browser and mobile apps and desktop clients.
    .DESCRIPTION
    A policy limited to legacy clients (Exchange ActiveSync and other clients, as a legacy authentication block
    is) does not apply to browser and modern sign-ins, so it cannot count as coverage. A policy that covers
    browser and mobile apps and desktop clients does: legacy clients cannot do MFA at all, and whether they are
    blocked is checked by MP.CA.Inv.Condition-10. An empty list or 'all' means every client app type.
    A policy limited to authentication flows (device code flow, authentication transfer) applies only to those
    flows, so it does not count either. -IgnoreAuthenticationFlows skips that test, for checks about those flows.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy, [switch] $IgnoreAuthenticationFlows)
    if (-not $IgnoreAuthenticationFlows -and [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.authenticationFlows.transferMethods' -Default '')) { return $false }
    $types = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
    if ($types.Count -eq 0 -or $types -contains 'all') { return $true }
    return ($types -contains 'browser') -and ($types -contains 'mobileAppsAndDesktopClients')
}

function Get-CAInvPolicyNarrowing {
    <#
    .SYNOPSIS
    The conditions that make a policy apply to only part of the sign-ins, as objects with Condition and Label.
    .DESCRIPTION
    A coverage check counts a policy only when nothing but its users, resources and grant limit where it applies.
    These conditions narrow it: device platforms, locations, client apps other than all modern clients
    (Test-CAInvPolicyModernClients), user, sign-in, service principal, insider and agent risk, a device filter and
    authentication flows. Selecting every user, sign-in, service principal or agent risk level (none, low, medium
    and high) does not narrow. 'all' platforms, 'All' locations and transfer method 'none' do not narrow.
    Every condition limits where a policy applies, so a condition that this function does not know narrows as well: access
    through an assistive agent, the environment an agent runs in (conditions.agentContext), or one that Microsoft adds later.
    -Allow names the conditions that are the point of the check, so they do not count as narrowing:
    Platforms, Locations, ClientApps, UserRisk, SignInRisk, ServicePrincipalRisk, InsiderRisk, AgentIdRisk,
    DeviceFilter and AuthenticationFlows.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [object] $Policy,
        [ValidateSet('Platforms', 'Locations', 'ClientApps', 'UserRisk', 'SignInRisk', 'ServicePrincipalRisk', 'InsiderRisk', 'AgentIdRisk', 'DeviceFilter', 'AuthenticationFlows')]
        [string[]] $Allow = @()
    )
    # Values as a flat list: some conditions are arrays, flags enums such as transferMethods are one string.
    $value = @{}
    foreach ($path in @('platforms.includePlatforms', 'platforms.excludePlatforms', 'locations.includeLocations', 'locations.excludeLocations',
            'userRiskLevels', 'signInRiskLevels', 'servicePrincipalRiskLevels', 'insiderRiskLevels', 'agentIdRiskLevels', 'authenticationFlows.transferMethods')) {
        $value[$path] = @(@(Get-CAInvProperty -InputObject $Policy -Path "conditions.$path" -Default @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
    }
    $allRisk = @('none', 'low', 'medium', 'high')
    $someRisk = @{}
    foreach ($path in @('userRiskLevels', 'signInRiskLevels', 'servicePrincipalRiskLevels', 'agentIdRiskLevels')) {
        $someRisk[$path] = $value[$path].Count -gt 0 -and @($allRisk | Where-Object { $_ -notin $value[$path] }).Count -gt 0
    }
    $narrowing = [ordered]@{
        Platforms            = ($value['platforms.includePlatforms'].Count -gt 0 -and $value['platforms.includePlatforms'] -notcontains 'all') -or @($value['platforms.excludePlatforms'] | Where-Object { $_ -ne 'none' }).Count -gt 0
        Locations            = ($value['locations.includeLocations'].Count -gt 0 -and $value['locations.includeLocations'] -notcontains 'All') -or @($value['locations.excludeLocations'] | Where-Object { $_ -ne 'none' }).Count -gt 0
        ClientApps           = -not (Test-CAInvPolicyModernClients -Policy $Policy -IgnoreAuthenticationFlows)
        UserRisk             = $someRisk['userRiskLevels']
        SignInRisk           = $someRisk['signInRiskLevels']
        ServicePrincipalRisk = $someRisk['servicePrincipalRiskLevels']
        InsiderRisk          = @($value['insiderRiskLevels'] | Where-Object { $_ -ne 'none' }).Count -gt 0
        AgentIdRisk          = $someRisk['agentIdRiskLevels']
        DeviceFilter         = [bool](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.rule' -Default '') -or
            (Test-CAInvConditionSet -Value (Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.excludeDevices' -Default $null)) -or (Test-CAInvConditionSet -Value (Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.excludeDeviceStates' -Default $null)) -or
            (Test-CAInvConditionSet -Value (Get-CAInvProperty -InputObject $Policy -Path 'conditions.deviceStates.excludeStates' -Default $null))
        AuthenticationFlows  = @($value['authenticationFlows.transferMethods'] | Where-Object { $_ -ne 'none' }).Count -gt 0
    }
    # The identities (users, agents, clientApplications) and the resources (applications) are judged by the caller.
    $known = 'users', 'agents', 'clientApplications', 'applications', 'clientAppTypes', 'platforms', 'locations', 'devices', 'deviceStates', 'authenticationFlows',
        'userRiskLevels', 'signInRiskLevels', 'servicePrincipalRiskLevels', 'insiderRiskLevels', 'agentIdRiskLevels'
    $conditions = Get-CAInvProperty -InputObject $Policy -Path 'conditions' -Default $null
    $names = if ($conditions -is [System.Collections.IDictionary]) { @($conditions.Keys) } elseif ($conditions) { @($conditions.PSObject.Properties.Name) } else { @() }
    $unknown = @($names | Where-Object { $_ -notin $known -and $_ -notlike '*@odata*' -and (Test-CAInvConditionSet -Value (Get-CAInvProperty -InputObject $conditions -Path $_ -Default $null)) })
    if (Test-CAInvConditionSet -Value (Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.userFilter' -Default $null)) { $unknown += 'userFilter' }
    $labels = @{
        Platforms = 'device platforms'; Locations = 'locations'; ClientApps = 'client apps'; UserRisk = 'user risk'; SignInRisk = 'sign-in risk'
        ServicePrincipalRisk = 'service principal risk'; InsiderRisk = 'insider risk'; AgentIdRisk = 'agent risk'; DeviceFilter = 'device filter'
        AuthenticationFlows = 'authentication flows'
    }
    foreach ($condition in $narrowing.Keys) {
        if ($narrowing[$condition] -and $condition -notin $Allow) { [pscustomobject]@{ Condition = $condition; Label = $labels[$condition] } }
    }
    foreach ($name in $unknown) { [pscustomobject]@{ Condition = $name; Label = $(if ($name -eq 'agentContext') { 'agent access' } else { "condition '$name'" }) } }
}

function Test-CAInvConditionSet {
    # Whether a condition holds any value. An object or list with only empty values, 'none' or false is not set.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Value)
    if ($null -eq $Value) { return $false }
    if ($Value -is [string]) { return $Value -notin '', 'none' }
    if ($Value -is [bool]) { return $Value }
    if ($Value -is [ValueType]) { return $true }
    $parts = if ($Value -is [System.Collections.IDictionary]) { @($Value.Keys | Where-Object { $_ -notlike '*@odata*' } | ForEach-Object { , $Value[$_] }) }
        elseif ($Value -is [System.Collections.IEnumerable]) { @($Value) }
        else { @($Value.PSObject.Properties | Where-Object { $_.Name -notlike '*@odata*' } | ForEach-Object { , $_.Value }) }
    foreach ($part in $parts) { if (Test-CAInvConditionSet -Value $part) { return $true } }
    $false
}

function Get-CAInvNarrowedFinding {
    <#
    .SYNOPSIS
    Summary sentence and table rows for the policies that would count for a check but are narrowed.
    .DESCRIPTION
    -Policies are the narrowed policies, -Allow the conditions the check allows (see Get-CAInvPolicyNarrowing).
    -Singular and -Plural complete "N policies ..., but only for part of the sign-ins": for example
    'requires all users to use MFA for Azure management'.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Policies,
        [string[]] $Allow = @(),
        [Parameter(Mandatory)] [string] $Singular,
        [Parameter(Mandatory)] [string] $Plural
    )
    $Policies = @($Policies | Where-Object { $_ })
    $rows = @($Policies | Sort-Object { [string]$_.displayName } | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Narrowed by' = @(Get-CAInvPolicyNarrowing -Policy $_ -Allow $Allow | ForEach-Object Label) -join ', ' }
        })
    [pscustomobject]@{
        Summary = "$(Format-CAInvCount $Policies.Count 'policy' 'policies') $(if ($Policies.Count -eq 1) { $Singular } else { $Plural }), but only for part of the sign-ins."
        Rows    = $rows
    }
}

function Get-CAInvApplicationMember {
    <#
    .SYNOPSIS
    The app ids that are known to be part of a group of apps in Conditional Access: Office365, MicrosoftAdminPortals or
    797f4846-ba00-4fd7-ba43-dac1f8f63013 (Windows Azure Service Management API). Nothing for every other app.
    .DESCRIPTION
    The groups overlap: the Azure portal is in the last two, the Office 365 portal and Protection Center are in the first
    two. Sources: Microsoft Learn, 'Conditional Access: Target resources' (names and app ids of the admin portals, the Azure
    portal in the management API) and 'Apps included in Conditional Access Office 365 app suite' (names only, so only the
    apps of which the id is known are here).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [AllowEmptyString()] [string] $Group)
    switch ($Group) {
        'Office365' {
            # Exchange Online, SharePoint Online, Teams, the Office 365 portal and Protection Center.
            '00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe'
            '00000006-0000-0ff1-ce00-000000000000', '80ccca67-54bd-44ab-8625-4b79c4dc7775'
        }
        'MicrosoftAdminPortals' {
            # Exchange admin center, the Azure portal, the Office 365 portal and Protection Center.
            '497effe9-df71-4043-a8bb-14cf78c4b63b', 'c44b4083-3bb0-49c1-b47d-974e53cbdf3c'
            '00000006-0000-0ff1-ce00-000000000000', '80ccca67-54bd-44ab-8625-4b79c4dc7775'
        }
        '797f4846-ba00-4fd7-ba43-dac1f8f63013' { 'c44b4083-3bb0-49c1-b47d-974e53cbdf3c' }
    }
}

function Get-CAInvApplicationGroup {
    # The groups of apps that this app is known to be part of (Get-CAInvApplicationMember). A policy that names the group holds the app.
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [AllowEmptyString()] [string] $Application)
    foreach ($group in 'Office365', 'MicrosoftAdminPortals', '797f4846-ba00-4fd7-ba43-dac1f8f63013') {
        if ($Application -in @(Get-CAInvApplicationMember -Group $group)) { $group }
    }
}

function Get-CAInvSharedApplication {
    <#
    .SYNOPSIS
    The apps that are part of two or more of these groups, and that the list does not name itself.
    .DESCRIPTION
    One policy leaves out Microsoft Admin Portals and another one the Windows Azure Service Management API. Each group is
    then still in one of the policies, but the Azure portal is in neither. So it needs a look of its own.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowEmptyCollection()] [AllowNull()] [string[]] $Application)
    @($Application | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { Get-CAInvApplicationMember -Group $_ } |
            Group-Object | Where-Object { $_.Count -gt 1 -and $_.Name -notin $Application } | ForEach-Object Name)
}

function Format-CAInvSharedApplication {
    # The name in a result of an app that two groups share (Get-CAInvSharedApplication).
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Application)
    $name = switch ($Application) {
        'c44b4083-3bb0-49c1-b47d-974e53cbdf3c' { 'Azure portal' }
        '00000006-0000-0ff1-ce00-000000000000' { 'Microsoft Office 365 Portal' }
        '80ccca67-54bd-44ab-8625-4b79c4dc7775' { 'Protection Center' }
        default { 'App' }
    }
    "$name ($Application, part of two groups of apps that policies leave out)"
}

function Get-CAInvOfficeSuiteApp {
    # The app ids that are known to be part of the Office 365 suite.
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    Write-CAInvTrace 'helper Get-CAInvOfficeSuiteApp'
    Get-CAInvApplicationMember -Group 'Office365'
}

function Test-CAInvPolicyIncludesApplication {
    <#
    .SYNOPSIS
    True when the policy targets the application value (an appId or a keyword such as MicrosoftAdminPortals),
    either directly, through 'All' or through a group of apps, and does not exclude it.
    .DESCRIPTION
    Office365 is a group of apps: including it includes its members and excluding it excludes them. The same goes for
    Microsoft Admin Portals and the Windows Azure Service Management API. Get-CAInvApplicationMember holds the known members.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $Application
    )
    $include = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.includeApplications' -Default @())
    $exclude = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.excludeApplications' -Default @())
    $groups = @(Get-CAInvApplicationGroup -Application $Application)
    if ($exclude -contains 'Office365' -and $Application -in @('All', 'Office365')) { return $false }
    if (@($groups | Where-Object { $_ -in $exclude }).Count -gt 0) { return $false }
    $included = $include -contains 'All' -or $include -contains $Application -or @($groups | Where-Object { $_ -in $include }).Count -gt 0
    return $included -and $exclude -notcontains $Application
}

function Get-CAInvExcludedApplicationNote {
    <#
    .SYNOPSIS
    A closing sentence for a Passed summary when some of the counted policies exclude single applications, else ''.
    .DESCRIPTION
    'All resources' is not the whole truth for such a policy; MP.CA.Inv.Foundation-12 judges those exclusions.
    An application filter in exclude mode counts too.
    -IgnoreApplication lists appIds whose exclusion is expected and does not count.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [object[]] $Policies,
        [string[]] $IgnoreApplication = @()
    )
    $count = @($Policies | Where-Object {
        @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ -and $_ -notin $IgnoreApplication }).Count -gt 0 -or
        (Test-CAInvPolicyFiltersAppsOut $_)
    }).Count
    if ($count -eq 0) { return '' }
    " $count of these policies $(if ($count -eq 1) { 'excludes' } else { 'exclude' }) applications; MP.CA.Inv.Foundation-12 judges those."
}

function Get-CAInvPolicyConditionGap {
    <#
    .SYNOPSIS
    Whether policies with conditions together leave sign-ins of one user open: Open, Closed or Unknown.
    .DESCRIPTION
    A policy applies only when all its conditions are met (Microsoft Learn), and one policy that applies is enough. So a sign-in is
    open when every policy has a condition that it does not meet. Platforms and risk levels are compared by value, and locations
    by the named locations in the policies. Named locations can overlap, so a gap between them counts only when it exists however
    they overlap. Any other condition (client apps, device filter, insider risk and so on) is compared as a whole: the same text is
    the same condition, and how two different ones of the same kind relate is not worked out.
    -Policies are the policies that apply to the user and each have a condition (Get-CAInvPolicyNarrowing).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()] [object[]] $Policies = @())
    $all = @($Policies | Where-Object { $_ })
    # One policy with a condition always leaves the sign-ins that do not meet it.
    if ($all.Count -le 1) { return 'Open' }
    $paths = @{
        ClientApps = @('clientAppTypes'); ServicePrincipalRisk = @('servicePrincipalRiskLevels'); InsiderRisk = @('insiderRiskLevels'); AgentIdRisk = @('agentIdRiskLevels')
        DeviceFilter = @('devices', 'deviceStates'); AuthenticationFlows = @('authenticationFlows'); userFilter = @('users.userFilter')
    }
    $parts = @(foreach ($policy in $all) {
        $names = @(Get-CAInvPolicyNarrowing -Policy $policy | ForEach-Object Condition)
        $part = @{ Platforms = $null; Locations = $null; UserRisk = $null; SignInRisk = $null; Other = @{} }
        foreach ($name in $names) {
            switch ($name) {
                'Platforms' { $part.Platforms = @{ In = @(Get-CAInvConditionValue -Policy $policy -Path 'platforms.includePlatforms'); Out = @(Get-CAInvConditionValue -Policy $policy -Path 'platforms.excludePlatforms') } }
                'Locations' { $part.Locations = @{ In = @(Get-CAInvConditionValue -Policy $policy -Path 'locations.includeLocations'); Out = @(Get-CAInvConditionValue -Policy $policy -Path 'locations.excludeLocations') } }
                'UserRisk' { $part.UserRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.userRiskLevels' -Default @()) }
                'SignInRisk' { $part.SignInRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.signInRiskLevels' -Default @()) }
                default {
                    $from = if ($paths.ContainsKey($name)) { $paths[$name] } else { @($name) }
                    $part.Other[$name] = @($from | ForEach-Object { ConvertTo-Json -InputObject (Get-CAInvProperty -InputObject $policy -Path "conditions.$_" -Default $null) -Depth 9 -Compress }) -join '|'
                }
            }
        }
        $part
    })
    $platforms = @(@($parts | Where-Object { $_.Platforms } | ForEach-Object { $_.Platforms.In; $_.Platforms.Out } | Where-Object { $_ -ne 'all' }) + 'other' | Sort-Object -Unique)
    $places = @($parts | Where-Object { $_.Locations } | ForEach-Object { $_.Locations.In; $_.Locations.Out } | Where-Object { $_ -ne 'All' } | Sort-Object -Unique)
    # Locations that stand in the same lists of every policy make no difference to each other, so one of them is enough.
    $places = @($places | Group-Object { $place = $_; @($parts | ForEach-Object { if ($_.Locations) { "$($place -in $_.Locations.In)$($place -in $_.Locations.Out)" } }) -join '|' } | ForEach-Object { $_.Group[0] })
    $levels = 'none', 'low', 'medium', 'high'
    $userLevels = if (@($parts | Where-Object { $_.UserRisk }).Count -gt 0) { $levels } else { @('any') }
    $signInLevels = if (@($parts | Where-Object { $_.SignInRisk }).Count -gt 0) { $levels } else { @('any') }
    $others = @($parts | ForEach-Object { foreach ($name in $_.Other.Keys) { "$name|$($_.Other[$name])" } } | Sort-Object -Unique)
    if ($places.Count -gt 5 -or $others.Count -gt 5) { return 'Unknown' }
    $anyOpen = $false
    foreach ($platform in $platforms) { foreach ($userLevel in $userLevels) { foreach ($signInLevel in $signInLevels) {
        # The policies that this platform and these risk levels leave: one of them has to apply through its other conditions.
        $left = @($parts | Where-Object { ($null -eq $_.Platforms -or (Test-CAInvConditionMet -Set $_.Platforms -Value $platform)) -and ($null -eq $_.UserRisk -or $userLevel -in $_.UserRisk) -and ($null -eq $_.SignInRisk -or $signInLevel -in $_.SignInRisk) })
        if ($left.Count -eq 0) { return 'Open' }
        $byPlatform = @($parts | Where-Object { $_.Platforms -and -not (Test-CAInvConditionMet -Set $_.Platforms -Value $platform) }).Count -gt 0
        for ($met = 0; $met -lt (1 -shl $others.Count); $met++) {
            $unmet = @(for ($n = 0; $n -lt $others.Count; $n++) { if (-not ($met -band (1 -shl $n))) { $others[$n] } })
            $still = @($left | Where-Object { $part = $_; @($part.Other.Keys | Where-Object { "$_|$($part.Other[$_])" -in $unmet }).Count -eq 0 })
            $open = @(for ($where = 0; $where -lt (1 -shl $places.Count); $where++) {
                $here = @(for ($n = 0; $n -lt $places.Count; $n++) { if ($where -band (1 -shl $n)) { $places[$n] } })
                if (@($still | Where-Object { $null -eq $_.Locations -or (Test-CAInvConditionMet -Set $_.Locations -Value $here) }).Count -eq 0) { $where }
            })
            if ($open.Count -eq 0) { continue }
            $anyOpen = $true
            # Two different conditions of one kind may leave no sign-in that meets neither.
            if (@($unmet | ForEach-Object { ($_ -split '\|')[0] } | Group-Object | Where-Object Count -gt 1).Count -gt 0) { continue }
            # A device filter can describe the platform too, so the two together may leave no sign-in either.
            if ($byPlatform -and @($unmet | Where-Object { $_ -like 'DeviceFilter|*' }).Count -gt 0) { continue }
            # Outside every named location, or inside one of them whatever it overlaps with.
            if ($open -contains 0) { return 'Open' }
            for ($n = 0; $n -lt $places.Count; $n++) {
                $inside = @(0..((1 -shl $places.Count) - 1) | Where-Object { $_ -band (1 -shl $n) })
                if (@($inside | Where-Object { $_ -notin $open }).Count -eq 0) { return 'Open' }
            }
        }
    } } }
    if ($anyOpen) { 'Unknown' } else { 'Closed' }
}

function Get-CAInvConditionValue {
    # The values of a condition as separate texts, without 'none'.
    [CmdletBinding()]
    param([AllowNull()] [object] $Policy, [Parameter(Mandatory)] [string] $Path)
    @(Get-CAInvProperty -InputObject $Policy -Path "conditions.$Path" -Default @()) -join ',' -split '[,\s]+' | Where-Object { $_ -and $_ -ne 'none' }
}

function Test-CAInvConditionMet {
    # Whether a sign-in with these values is in the include list (empty or all: everything) and not in the exclude list of -Set.
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [hashtable] $Set, [AllowEmptyCollection()] [string[]] $Value = @())
    if (@($Value | Where-Object { $_ -in $Set.Out }).Count -gt 0) { return $false }
    $Set.In.Count -eq 0 -or $Set.In -contains 'All' -or @($Value | Where-Object { $_ -in $Set.In }).Count -gt 0
}
