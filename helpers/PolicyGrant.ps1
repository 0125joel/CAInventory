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
    $operator = [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default '')
    # An operator that this pack does not know can ask for anything, also next to one control.
    if ($operator -notin '', 'AND', 'OR') { return $false }
    $operator -eq 'AND' -or $wanted.Count -eq $chosen.Count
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
    # Next to an operator that this pack does not know, no control is proof (Test-CAInvPolicyRequiresControl).
    [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default '') -in '', 'AND', 'OR' -and
        @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @()) -contains 'block'
}

function Get-CAInvFullBlockPolicy {
    <#
    .SYNOPSIS
    The policies that are on and block at every sign-in: all resources, none left out, no condition.
    .DESCRIPTION
    A block wins from every other policy (Microsoft Learn), so a user in one of these is covered in every coverage check
    (docs/test-sources.md, Covered per user). Never name one as a policy to add users to: that would lock them out.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [AllowNull()] [object[]] $Policies)
    Write-CAInvTrace 'helper Get-CAInvFullBlockPolicy'
    foreach ($policy in @($Policies | Where-Object { $_ })) {
        if (-not (Test-CAInvPolicyEnabled -Policy $policy) -or -not (Test-CAInvPolicyBlocks -Policy $policy) -or -not (Test-CAInvPolicyModernClients -Policy $policy)) { continue }
        $target = Get-CAInvPolicyTarget -Policy $policy
        if ($target.All -and -not $target.LeavesOut -and @(Get-CAInvPolicyNarrowing -Policy $policy).Count -eq 0) { $policy }
    }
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
    Every condition limits where a policy applies, so access through an assistive agent or the environment an agent runs in
    (conditions.agentContext) narrows as well. So does everything that this pack does not know (Get-CAInvUnknownSetting): a new
    condition, a new property of the users or the apps, or one of the policy itself, such as a rollout to part of the users.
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
    $labels = @{
        Platforms = 'device platforms'; Locations = 'locations'; ClientApps = 'client apps'; UserRisk = 'user risk'; SignInRisk = 'sign-in risk'
        ServicePrincipalRisk = 'service principal risk'; InsiderRisk = 'insider risk'; AgentIdRisk = 'agent risk'; DeviceFilter = 'device filter'
        AuthenticationFlows = 'authentication flows'
    }
    foreach ($condition in $narrowing.Keys) {
        if ($narrowing[$condition] -and $condition -notin $Allow) { [pscustomobject]@{ Condition = $condition; Label = $labels[$condition]; Path = '' } }
    }
    if (Test-CAInvConditionSet -Value (Get-CAInvProperty -InputObject $Policy -Path 'conditions.agentContext' -Default $null)) { [pscustomobject]@{ Condition = 'agentContext'; Label = 'agent access'; Path = 'conditions.agentContext' } }
    # What a policy asks (grantControls, sessionControls) and its state do not say where it applies. A new word in what it includes
    # adds users or apps, and takes none away. A new guest type and an application filter are read at their least and their most
    # (Set-CAInvSettingReading). A new value of a condition that is in the list above is not named twice.
    $told = @{ 'conditions.devices.deviceFilter.mode' = 'DeviceFilter'; 'conditions.platforms.includePlatforms' = 'Platforms'; 'conditions.clientAppTypes' = 'ClientApps' }
    foreach ($path in @(Get-CAInvUnknownSetting -Policy $Policy | ForEach-Object Path | Select-Object -Unique)) {
        if ($path -eq 'state' -or $path -match '^(grant|session)Controls\.|\.include(Users|Applications)$|\.guestOrExternalUserTypes$|\.applicationFilter\.mode$') { continue }
        if ($told[$path] -and $narrowing[$told[$path]] -and $told[$path] -notin $Allow) { continue }
        # Guests for other tenants are a choice of users, and users do not narrow.
        if ($path -eq 'conditions.planConflict' -and @(Get-CAInvProperty -InputObject $Policy -Path $path -Default @() | Where-Object { $_ -notmatch 'GuestsOrExternalUsers\.externalTenants$' }).Count -eq 0) { continue }
        if ($path -eq 'conditions.planConflict') { [pscustomobject]@{ Condition = $path; Label = 'a setting that the plan and the rule set differently'; Path = $path }; continue }
        $name = $path -replace '^conditions\.'
        [pscustomobject]@{ Condition = $path; Label = "$(if ($path -like 'conditions.*' -and $name -notlike '*.*') { 'condition' } else { 'setting' }) '$name'"; Path = $path }
    }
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
    They come from config/app-groups.json, with the source per group. The groups overlap: the Azure portal is in the last two,
    the Office 365 portal and the Security and Compliance Center are in the first two. An app that is not known here can still
    be part of a group: for a policy that is on, What If says so (Get-CAInvPolicyApplicationAnswer).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [AllowEmptyString()] [string] $Group)
    if (-not $Group) { return }
    foreach ($app in @((Read-CAInvApplicationGroup)[$Group].apps | Where-Object { $_ })) { [string]$app.id }
}

function Read-CAInvApplicationGroup {
    # config/app-groups.json: the id of a group of apps -> the group, with its apps (id and name). Read once per session.
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    if (-not $script:CAInvApplicationGroup) {
        $groups = @{}
        foreach ($group in (Read-CAInvConfig -Name 'app-groups').groups) { $groups[[string]$group.id] = $group }
        $script:CAInvApplicationGroup = $groups
    }
    $script:CAInvApplicationGroup
}

function Get-CAInvApplicationGroupId {
    # What a policy can name that stands for a group of apps. The last one stands for the agents of the tenant (config/app-groups.json).
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    'Office365', 'MicrosoftAdminPortals', '797f4846-ba00-4fd7-ba43-dac1f8f63013', 'AllAgentIdResources'
}

function Get-CAInvApplicationGroup {
    # The groups of apps that this app is known to be part of (Get-CAInvApplicationMember). A policy that names the group holds the app.
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [AllowEmptyString()] [string] $Application)
    foreach ($group in @(Get-CAInvApplicationGroupId)) {
        if ($Application -in @(Get-CAInvApplicationMember -Group $group)) { $group }
    }
}

function ConvertTo-CAInvApplicationMap {
    <#
    .SYNOPSIS
    Per policy what its lists say about apps, so many apps can be looked up without reading the policy again.
    .OUTPUTS
    Policy, Include and Exclude (sets), Mode (of the application filter), Group (the groups of apps that it names), WordIn and
    WordOut (whether it includes, or leaves out, a word that this pack does not know).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $groups = @(Get-CAInvApplicationGroupId)
    foreach ($policy in @($Policies | Where-Object { $_ })) {
        $include, $exclude = foreach ($side in 'include', 'exclude') {
            $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($name in @(Get-CAInvProperty -InputObject $policy -Path "conditions.applications.${side}Applications" -Default @())) { if ($name) { [void]$set.Add([string]$name) } }
            , $set
        }
        $named = @($groups | Where-Object { $include.Contains($_) -or $exclude.Contains($_) })
        [pscustomobject]@{
            Policy  = $policy; Include = $include; Exclude = $exclude; Group = $named
            Mode    = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.applicationFilter.mode' -Default '')
            WordIn  = -not $include.Contains('All') -and @($include | Where-Object { $_ -ne 'None' -and $_ -notin $groups -and -not (Test-CAInvObjectId $_) }).Count -gt 0
            WordOut = @($exclude | Where-Object { $_ -notin $groups -and -not (Test-CAInvObjectId $_) }).Count -gt 0
        }
    }
}

function Get-CAInvApplicationState {
    <#
    .SYNOPSIS
    Whether a policy holds one app: In, Out, or Filter when only its application filter decides and What If does not say.
    .DESCRIPTION
    The one place that decides this for a check about all apps. A group of apps is never judged as one: it is taken apart in its
    apps (Get-CAInvApplicationPart). What a policy leaves out wins from what it includes. A policy is for what it includes, so a
    filter that adds apps changes nothing in a policy for all apps (Microsoft Learn).
    When a group, a filter or a word decides, What If is asked. A word that this pack does not know never counts as protection.
    .PARAMETER Entry
    The policy, from ConvertTo-CAInvApplicationMap.
    .PARAMETER Of
    The group that the app is looked at for: a policy that names that group needs no question.
    .PARAMETER Group
    The other groups that the app is part of, or is taken to be part of.
    .PARAMETER Certain
    Ask nothing, and give Ask when something other than the names in the policy decides.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Entry, [Parameter(Mandatory)] [string] $Application, [string] $Of = '', [AllowEmptyCollection()] [string[]] $Group = @(), [switch] $Certain)
    if ($Entry.Exclude.Contains($Application) -or ($Of -and $Entry.Exclude.Contains($Of))) { return 'Out' }
    $byName = $Entry.Include.Contains('All') -or $Entry.Include.Contains($Application) -or ($Of -and $Entry.Include.Contains($Of))
    $others = $Entry.Group.Count -gt 0 -and @($Entry.Group | Where-Object { $_ -ne $Of -and $_ -ne $Application }).Count -gt 0
    if (-not $others -and -not $(if ($byName) { $Entry.WordOut } else { $Entry.WordIn }) -and $Entry.Mode -in '', $(if ($byName) { 'include' } else { 'exclude' })) { return $(if ($byName) { 'In' } else { 'Out' }) }
    if ($Certain) { return 'Ask' }
    $answer = Get-CAInvPolicyApplicationAnswer -Policy $Entry.Policy -Application $Application
    if ($answer) { return $answer }
    foreach ($name in $Group) { if ($name -and $Entry.Exclude.Contains($name)) { return 'Out' } }
    $in = $byName
    foreach ($name in $Group) { if ($name -and $Entry.Include.Contains($name)) { $in = $true } }
    if ($Entry.Mode -notin '', $(if ($in) { 'include' } else { 'exclude' })) { return 'Filter' }
    if ($in -and -not $Entry.WordOut) { 'In' } else { 'Out' }
}

function Get-CAInvApplicationPart {
    <#
    .SYNOPSIS
    The apps to look at one by one to know whether policies hold a whole group of apps.
    .DESCRIPTION
    Every known app of a group of which Microsoft Learn gives each app. For the others also the group itself: it stands for every
    app of the group that no policy says anything else about. Of Office 365 only the apps are looked at that a policy names by
    itself or through another group, and when a policy has an application filter also Exchange Online, SharePoint Online and Teams:
    a question to What If per known app would take a minute, and could not prove that the filter holds the apps without a known id.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Group, [AllowNull()] [AllowEmptyCollection()] [object[]] $Map)
    if ((Read-CAInvApplicationGroup)[$Group].open) { $Group }
    $members = @(Get-CAInvApplicationMember -Group $Group)
    if ($Group -ne 'Office365') { return $members }
    $look = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in @($Map | Where-Object { $_ })) {
        foreach ($set in $entry.Include, $entry.Exclude) { $look.UnionWith($set) }
        foreach ($other in $entry.Group) { if ($other -ne $Group) { foreach ($app in @(Get-CAInvApplicationMember -Group $other)) { [void]$look.Add($app) } } }
        if ($entry.Mode) { foreach ($app in '00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe') { [void]$look.Add($app) } }
    }
    $members | Where-Object { $look.Contains($_) }
}

function Get-CAInvApplicationPlace {
    <#
    .SYNOPSIS
    Where an app can be: '' (only in the groups that it is known to be in) and the id of each other group that it may be part of.
    .DESCRIPTION
    Microsoft Learn does not give the id of every app in Office 365 and in the Windows Azure Service Management API
    (config/app-groups.json, open), and which apps are agents is not read. So an app that is not in the list can still be part of
    one of them. Never of two: the one app of Azure management without a known id is Azure Data Lake, the list of Office 365 on
    Learn does not name it, and neither is an agent of the tenant. Only a group that one of the policies names matters.
    What If about a policy that is on, where only a group decides, says which places are left.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string] $Application, [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies, [AllowNull()] [AllowEmptyCollection()] [object[]] $Map)
    # Only an app has an id. A word, or a group, is not part of another group.
    if ($Application -in @(Get-CAInvApplicationGroupId) -or -not (Test-CAInvObjectId $Application)) { return '' }
    if (-not $Map) { $Map = @(ConvertTo-CAInvApplicationMap -Policies $Policies) }
    $named = @($Map | ForEach-Object Group | Select-Object -Unique)
    $places = @('') + @($named | Where-Object { Test-CAInvApplicationMayBePart -Application $Application -Group $_ })
    $known = @(Get-CAInvApplicationGroup -Application $Application)
    foreach ($entry in $Map) {
        if ($places.Count -eq 1) { break }
        # A word that this pack does not know can put the app in the policy or leave it out too: the answer says nothing about a group.
        if ($entry.WordIn -or $entry.WordOut -or @($entry.Group | Where-Object { $_ -in $places }).Count -eq 0) { continue }
        $answer = Get-CAInvPolicyApplicationAnswer -Policy $entry.Policy -Application $Application
        if (-not $answer) { continue }
        $fits = @($places | Where-Object {
                $names = @($Application) + $known + @($_ | Where-Object { $_ })
                if (@($names | Where-Object { $entry.Exclude.Contains($_) }).Count -gt 0) { return $answer -eq 'Out' }
                $in = $entry.Include.Contains('All') -or @($names | Where-Object { $entry.Include.Contains($_) }).Count -gt 0
                # The filter can add an app that is not included, or leave out one that is.
                $entry.Mode -notin '', $(if ($in) { 'include' } else { 'exclude' }) -or $in -eq ($answer -eq 'In')
            })
        if ($fits.Count -gt 0) { $places = $fits }
    }
    $places
}

function Get-CAInvApplicationReading {
    <#
    .SYNOPSIS
    Per place where an app can be (Get-CAInvApplicationPlace) the policies that hold it there.
    .DESCRIPTION
    An app that no policy holds in any place is a gap. One that is held in every place is covered, also when it is by another
    policy each time. Anything in between is not known. When only the application filter of a policy decides whether it holds the
    app, and What If does not say so, each place comes twice: without and with those policies. When their filters have the same
    rule: once with the policies that add its apps, and once with the ones that leave them out.
    -Of: the group that the app is looked at for. -Except: groups that may be left out as a whole, so an app in them does not
    matter; nothing comes back for an app that can only be there. -Map: ConvertTo-CAInvApplicationMap of the policies.
    .OUTPUTS
    Group (empty for no other group), Policies and Filter (the policies of which only the filter decides).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies, [Parameter(Mandatory)] [string] $Application, [string] $Of = '', [AllowNull()] [AllowEmptyCollection()] [string[]] $Except = @(), [AllowNull()] [AllowEmptyCollection()] [object[]] $Map)
    if (-not $Map) { $Map = @(ConvertTo-CAInvApplicationMap -Policies $Policies) }
    $known = @(Get-CAInvApplicationGroup -Application $Application | Where-Object { $_ -ne $Of })
    foreach ($place in @(Get-CAInvApplicationPlace -Application $Application -Map $Map)) {
        if ($place -and $place -in $Except) { continue }
        $groups = @(@($known) + @($place) | Where-Object { $_ })
        $filter = [System.Collections.Generic.List[object]]::new()
        $holds = [System.Collections.Generic.List[object]]::new()
        foreach ($entry in $Map) {
            switch (Get-CAInvApplicationState -Entry $entry -Application $Application -Of $Of -Group $groups) { 'In' { $holds.Add($entry.Policy) } 'Filter' { $filter.Add($entry) } }
        }
        if ($filter.Count -eq 0) { [pscustomobject]@{ Group = $place; Policies = $holds.ToArray(); Filter = @() }; continue }
        $first, $second = @(), @($filter)
        # With one rule the app matches it or not: the policies that add its apps hold it, or else the ones that leave them out.
        if (@($filter | ForEach-Object { ([string](Get-CAInvProperty -InputObject $_.Policy -Path 'conditions.applications.applicationFilter.rule' -Default '')).Trim() } | Select-Object -Unique).Count -eq 1) {
            $first, $second = @($filter | Where-Object Mode -EQ 'include'), @($filter | Where-Object Mode -NE 'include')
        }
        foreach ($side in $first, $second) { [pscustomobject]@{ Group = $place; Policies = $holds.ToArray() + @($side | ForEach-Object { $_.Policy }); Filter = @($filter | ForEach-Object { $_.Policy }) } }
    }
}

function Test-CAInvPolicyHoldsGroup {
    <#
    .SYNOPSIS
    Whether a policy holds every app of a group of apps: Yes, No or Unknown.
    .DESCRIPTION
    A policy can hold a group and still leave out one of its apps, by name, through another group or with a filter, and it can hold
    every app of a group without naming the group. So each app is looked at (Get-CAInvApplicationPart). -Allow: what it may leave out.
    -Map: the policies that What If can be asked about, to know whether an app that this policy leaves out is part of the group.
    -Certain: ask nothing; Yes only when the names in the policy show it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Entry, [Parameter(Mandatory)] [string] $Group, [AllowNull()] [AllowEmptyCollection()] [string[]] $Allow = @(), [AllowNull()] [AllowEmptyCollection()] [object[]] $Map, [switch] $Certain)
    $said = 'Yes'
    foreach ($app in @(Get-CAInvApplicationPart -Group $Group -Map @($Entry) | Where-Object { $_ -eq $Group -or $_ -notin $Allow })) {
        $state = Get-CAInvApplicationState -Entry $Entry -Application $app -Of $Group -Group @(Get-CAInvApplicationGroup -Application $app | Where-Object { $_ -ne $Group }) -Certain:$Certain
        if ($state -eq 'Out') { return 'No' }
        if ($state -ne 'In') { $said = 'Unknown' }
    }
    foreach ($app in $Entry.Exclude) {
        if ($app -in $Allow -or -not (Test-CAInvApplicationMayBePart -Application $app -Group $Group)) { continue }
        $places = if ($Certain) { @('', $Group) } else { @(Get-CAInvApplicationPlace -Application $app -Map $Map) }
        if ($places -contains $Group) { if ($places.Count -eq 1) { return 'No' }; $said = 'Unknown' }
    }
    $said
}

function Test-CAInvApplicationMayBePart {
    # Whether an app that is not in the list of a group can still be part of it (config/app-groups.json).
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Application, [Parameter(Mandatory)] [string] $Group)
    $entry = (Read-CAInvApplicationGroup)[$Group]
    if (-not (Test-CAInvObjectId $Application) -or $Application -in @(Get-CAInvApplicationGroupId)) { return $false }
    if (-not $entry.open -or $Application -in @($entry.apps.id) -or $Application -in @((Get-CAInvProperty -InputObject $entry -Path 'outside' -Default @()) | ForEach-Object id)) { return $false }
    # Of Azure management only one app has no id here, so an app that is known from another group is not that one, and no agent either.
    $Group -eq 'Office365' -or @(Get-CAInvApplicationGroup -Application $Application).Count -eq 0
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
    <#
    .SYNOPSIS
    The name in a result of an app that a policy leaves out through a group of apps.
    .PARAMETER Excluded
    What the policies leave out: when the app is in two of those groups, the name says so.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Application, [AllowNull()] [AllowEmptyCollection()] [string[]] $Excluded)
    $groups = Read-CAInvApplicationGroup
    $name = [string]@(@(Get-CAInvApplicationGroupId | ForEach-Object { $groups[$_].apps } | Where-Object id -EQ $Application | ForEach-Object name) + 'App')[0]
    $in = @(Get-CAInvApplicationGroup -Application $Application | Where-Object { $_ -in $Excluded })
    "$name ($Application, part of $(if ($in.Count -eq 1) { $groups[$in[0]].name } else { 'two groups of apps that policies leave out' }))"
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
    Microsoft Admin Portals and the Windows Azure Service Management API. When a group or an application filter decides about an
    app of a policy that is on, What If answers (Get-CAInvPolicyApplicationAnswer). Without an answer the known members
    (Get-CAInvApplicationMember) decide, and a filter is left out: see Test-CAInvPolicyMayIncludeApplication.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $Application
    )
    $answer = Get-CAInvPolicyApplicationAnswer -Policy $Policy -Application $Application
    if ($answer) { return $answer -eq 'In' }
    $include = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.includeApplications' -Default @())
    $exclude = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.excludeApplications' -Default @())
    if ($exclude -contains 'Office365' -and $Application -eq 'All') { return $false }
    # Leaving the app or one of its groups out wins from everything that the policy includes.
    $names = @(@($Application) + @(Get-CAInvApplicationGroup -Application $Application) | Where-Object { $_ })
    if (@($names | Where-Object { $_ -in $exclude }).Count -gt 0) { return $false }
    $include -contains 'All' -or @($names | Where-Object { $_ -in $include }).Count -gt 0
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
        DeviceFilter = @('devices', 'deviceStates'); AuthenticationFlows = @('authenticationFlows')
    }
    $parts = @(foreach ($policy in $all) {
        $narrowing = @(Get-CAInvPolicyNarrowing -Policy $policy)
        $part = @{ Platforms = $null; Locations = $null; UserRisk = $null; SignInRisk = $null; Other = @{} }
        foreach ($item in $narrowing) {
            $name = $item.Condition
            switch ($name) {
                'Platforms' { $part.Platforms = @{ In = @(Get-CAInvConditionValue -Policy $policy -Path 'platforms.includePlatforms'); Out = @(Get-CAInvConditionValue -Policy $policy -Path 'platforms.excludePlatforms') } }
                'Locations' { $part.Locations = @{ In = @(Get-CAInvConditionValue -Policy $policy -Path 'locations.includeLocations'); Out = @(Get-CAInvConditionValue -Policy $policy -Path 'locations.excludeLocations') } }
                'UserRisk' { $part.UserRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.userRiskLevels' -Default @()) }
                'SignInRisk' { $part.SignInRisk = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.signInRiskLevels' -Default @()) }
                default {
                    $from = if ($paths.ContainsKey($name)) { @($paths[$name] | ForEach-Object { "conditions.$_" }) } else { @($item.Path) }
                    $part.Other[$name] = @($from | ForEach-Object { ConvertTo-Json -InputObject (Get-CAInvProperty -InputObject $policy -Path $_ -Default $null) -Depth 9 -Compress }) -join '|'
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
