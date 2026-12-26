function ConvertTo-CAInvFilterValue {
    <#
    .SYNOPSIS
    Reduces a rule part without parentheses to 'True', 'False' or 'Unknown'; $null when it is not well formed.
    .DESCRIPTION
    -not first, then -and and -or, with three values. With -Unregistered a -not gives 'Unknown'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [object[]] $Part,
        [bool] $Unregistered
    )
    $items = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $Part.Count; $i++) {
        if ($Part[$i] -ne '-not') { $items.Add($Part[$i]); continue }
        $i++
        if ($i -ge $Part.Count -or $Part[$i] -notin 'True', 'False', 'Unknown') { return $null }
        $items.Add($(if ($Unregistered -or $Part[$i] -eq 'Unknown') { 'Unknown' } elseif ($Part[$i] -eq 'True') { 'False' } else { 'True' }))
    }
    if ($items.Count % 2 -eq 0) { return $null }
    $alternatives = [System.Collections.Generic.List[string]]::new()
    $current = $null
    for ($i = 0; $i -lt $items.Count; $i++) {
        if ($i % 2 -eq 1) {
            if ($items[$i] -eq '-or') { $alternatives.Add($current); $current = $null }
            elseif ($items[$i] -ne '-and') { return $null }
            continue
        }
        if ($items[$i] -notin 'True', 'False', 'Unknown') { return $null }
        $current = if ($null -eq $current) { $items[$i] }
            elseif ('False' -in $current, $items[$i]) { 'False' }
            elseif ('Unknown' -in $current, $items[$i]) { 'Unknown' }
            else { 'True' }
    }
    $alternatives.Add($current)
    if ($alternatives -contains 'True') { 'True' } elseif ($alternatives -contains 'Unknown') { 'Unknown' } else { 'False' }
}

function Test-CAInvDeviceFilterRule {
    <#
    .SYNOPSIS
    Whether a device filter rule matches a device: 'True', 'False' or 'Unknown'.
    .DESCRIPTION
    -Device holds the known properties of a registered device; $null is a device that is not registered in Microsoft
    Entra. Microsoft Learn (filter for devices, policy behavior): for an unregistered device every property is null, so a
    comparison with a positive operator (Equals, StartsWith, EndsWith, Contains, In) does not match and one with a
    negative operator does. A property that is not in -Device, -not on an unregistered device and any syntax this
    function does not know give 'Unknown', never a guess. -and binds stronger than -or.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Rule,
        [AllowNull()] [System.Collections.IDictionary] $Device
    )
    $pattern = '\G\s*(?:(?<open>\()|(?<close>\))|(?<logic>-(?:and|or|not)\b)|device\.(?<name>\w+)\s+-(?<op>\w+)\s+(?<value>\[[^\]]*\]|"[^"]*"|''[^'']*''|[^\s()\[\]"'']+))'
    $tokens = [System.Collections.Generic.List[object]]::new()
    $text = $Rule.TrimEnd()
    $position = 0
    while ($position -lt $text.Length) {
        $match = [regex]::new($pattern, 'IgnoreCase').Match($text, $position)
        if (-not $match.Success) { return 'Unknown' }
        $position = $match.Index + $match.Length
        if ($match.Groups['open'].Success) { $tokens.Add('('); continue }
        if ($match.Groups['close'].Success) { $tokens.Add(')'); continue }
        if ($match.Groups['logic'].Success) { $tokens.Add($match.Groups['logic'].Value.ToLowerInvariant()); continue }

        $operator = $match.Groups['op'].Value.ToLowerInvariant()
        $negative = $operator -in @('ne', 'notstartswith', 'notendswith', 'notcontains', 'notin')
        $positive = $operator -in @('eq', 'startswith', 'endswith', 'contains', 'in')
        if (-not $negative -and -not $positive) { return 'Unknown' }
        if ($null -eq $Device) { $tokens.Add($(if ($negative) { 'True' } else { 'False' })); continue }
        $name = $match.Groups['name'].Value
        $key = @($Device.Keys | Where-Object { $_ -eq $name })
        if ($key.Count -eq 0) { $tokens.Add('Unknown'); continue }
        $actual = [string]$Device[$key[0]]
        $raw = $match.Groups['value'].Value
        $wanted = @(if ($raw.StartsWith('[')) { $raw.Trim('[', ']') -split ',' } else { $raw }) | ForEach-Object { $_.Trim().Trim('"', "'") }
        $hit = switch ($operator -replace '^not', '') {
            { $_ -in 'eq', 'ne', 'in' } { $actual -in $wanted }
            'startswith' { $actual.StartsWith([string]$wanted, [System.StringComparison]::OrdinalIgnoreCase) }
            'endswith' { $actual.EndsWith([string]$wanted, [System.StringComparison]::OrdinalIgnoreCase) }
            'contains' { $actual.IndexOf([string]$wanted, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }
        }
        $tokens.Add($(if ([bool]$hit -ne $negative) { 'True' } else { 'False' }))
    }
    if ($tokens.Count -eq 0) { return 'Unknown' }

    # Reduce the list: innermost parentheses first.
    while ($tokens.Contains(')') -or $tokens.Contains('(')) {
        $close = $tokens.IndexOf(')')
        if ($close -lt 1) { return 'Unknown' }
        $open = $tokens.LastIndexOf('(', $close)
        if ($open -lt 0 -or $close - $open -lt 2) { return 'Unknown' }
        $value = ConvertTo-CAInvFilterValue -Part $tokens.GetRange($open + 1, $close - $open - 1).ToArray() -Unregistered ($null -eq $Device)
        if (-not $value) { return 'Unknown' }
        $tokens.RemoveRange($open, $close - $open + 1)
        $tokens.Insert($open, $value)
    }
    $value = ConvertTo-CAInvFilterValue -Part $tokens.ToArray() -Unregistered ($null -eq $Device)
    if ($value) { $value } else { 'Unknown' }
}

function Get-CAInvUnmanagedDeviceReach {
    <#
    .SYNOPSIS
    Which unmanaged devices the device filter of a policy leaves in scope: All, Part, None or Unknown.
    .DESCRIPTION
    Unmanaged is a device that is not compliant and not Microsoft Entra hybrid joined, as in the Microsoft template
    "Require reauthentication and disable browser persistence". Three such devices are tested: one that is not
    registered, a registered one and a Microsoft Entra joined one that is not compliant.
    All: the policy applies to all three, or it has no device filter. None: it does not apply to a device that is not
    registered, the most common case. Part: it applies to that one, but not to every registered one. Unknown: the rule
    uses a property that says nothing about being managed, or syntax this pack does not know.
    .OUTPUTS
    Reach, Mode (include, exclude or '') and Rule.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object] $Policy)
    $rule = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.rule' -Default '')
    $mode = [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.devices.deviceFilter.mode' -Default '')
    if (-not $rule) { return [pscustomobject]@{ Reach = 'All'; Mode = ''; Rule = '' } }
    $devices = @(
        $null
        @{ trustType = 'Workplace'; isCompliant = 'False' }
        @{ trustType = 'AzureAD'; isCompliant = 'False' }
    )
    $applies = @(foreach ($device in $devices) {
            $match = Test-CAInvDeviceFilterRule -Rule $rule -Device $device
            if ($mode -notin 'include', 'exclude' -or $match -eq 'Unknown') { 'Unknown' }
            elseif (($match -eq 'True') -eq ($mode -eq 'include')) { 'Yes' }
            else { 'No' }
        })
    $reach = if ($applies[0] -eq 'No') { 'None' }
        elseif ($applies -contains 'Unknown') { 'Unknown' }
        elseif ($applies -contains 'No') { 'Part' }
        else { 'All' }
    [pscustomobject]@{ Reach = $reach; Mode = $mode; Rule = $rule }
}

function Test-CAInvPolicyKeepsUnmanagedOut {
    <#
    .SYNOPSIS
    True when a device in scope of the policy gets in only if it is compliant or hybrid joined, or not at all.
    .DESCRIPTION
    With operator OR every selected control is an alternative, so all of them must be a compliant or hybrid joined
    device. With AND one of them is enough. Which devices are in scope is Get-CAInvUnmanagedDeviceReach.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    (Test-CAInvPolicyBlocks $Policy) -or (Test-CAInvPolicyRequiresControl -Policy $Policy -Control 'compliantDevice', 'domainJoinedDevice')
}

function Test-CAInvPolicyFiltersAppsOut {
    <#
    .SYNOPSIS
    True when an application filter can leave apps out of the policy; the policy does not show which ones.
    A filter with a mode that this pack does not know is read the same way, because it can leave apps out too.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.mode' -Default '') -notin '', 'include'
}

function ConvertTo-CAInvPlatformMap {
    # Platform -> the policies that apply to it (may be empty), for every platform Graph knows, each other value a policy
    # names and a platform Microsoft Entra does not recognize.
    [CmdletBinding()]
    param([AllowEmptyCollection()] [AllowNull()] [object[]] $Policies)
    $sets = @(foreach ($policy in @($Policies | Where-Object { $_ })) {
            $include = @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.includePlatforms' -Default @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
            $exclude = @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.excludePlatforms' -Default @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
            [pscustomobject]@{ Policy = $policy; All = $include.Count -eq 0 -or $include -contains 'all'; Include = $include; Exclude = $exclude }
        })
    $platforms = @(@('android', 'iOS', 'windows', 'windowsPhone', 'macOS', 'linux', 'not recognized') + @($sets.Include) + @($sets.Exclude) |
            Where-Object { $_ -and $_ -notin 'all', 'none' } | Sort-Object -Unique)
    $map = [ordered]@{}
    foreach ($platform in $platforms) {
        $map[$platform] = @($sets | Where-Object { ($_.All -or $_.Include -contains $platform) -and $_.Exclude -notcontains $platform -and $_.Exclude -notcontains 'all' } | ForEach-Object Policy)
    }
    $map
}

function ConvertTo-CAInvClientAppMap {
    # Client app group -> the policies that apply to it: 'browser', and 'apps' (mobile and desktop clients). A policy for only
    # legacy clients (Exchange ActiveSync, other clients) is in neither, so it counts for no modern client.
    [CmdletBinding()]
    param([AllowEmptyCollection()] [AllowNull()] [object[]] $Policies)
    Write-CAInvTrace 'helper ConvertTo-CAInvClientAppMap'
    $browser = [System.Collections.Generic.List[object]]::new()
    $apps = [System.Collections.Generic.List[object]]::new()
    foreach ($policy in @($Policies | Where-Object { $_ })) {
        $types = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.clientAppTypes' -Default @() | Where-Object { $_ })
        $everyone = $types.Count -eq 0 -or 'all' -in $types
        if ($everyone -or 'browser' -in $types) { $browser.Add($policy) }
        if ($everyone -or 'mobileAppsAndDesktopClients' -in $types) { $apps.Add($policy) }
    }
    [ordered]@{ browser = @($browser); apps = @($apps) }
}

function Get-CAInvPlatformSlice {
    <#
    .SYNOPSIS
    Policies that each apply to some device platforms, per platform, when together they leave no platform out.
    .DESCRIPTION
    A tenant can require a managed device on Windows and iOS and block every other platform. Each policy covers part of
    the sign-ins, together they cover them all. The caller passes only policies that nothing but the platform limits.
    Every platform Graph knows is tested, each other value a policy names, and a platform Microsoft Entra does not
    recognize (Microsoft Learn: a block for unsupported platforms includes any device and excludes the supported ones).
    .OUTPUTS
    Platform and Policies per platform, for Get-CAInvUserCoverage -Slices. Nothing when a platform has no policy.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [AllowNull()] [object[]] $Policies)
    Write-CAInvTrace 'helper Get-CAInvPlatformSlice'
    $map = ConvertTo-CAInvPlatformMap -Policies $Policies
    $slices = @(foreach ($platform in $map.Keys) {
            if ($map[$platform].Count -eq 0) { return }
            [pscustomobject]@{ Platform = $platform; Policies = $map[$platform] }
        })
    $slices
}

function Get-CAInvPolicyCollision {
    <#
    .SYNOPSIS
    The policies in -First that meet a policy in -Second in one browser session that no policy in -Keeper stops.
    .DESCRIPTION
    Microsoft Learn (howto-conditional-access-session-lifetime): all tabs in a browser session share a single session
    token, so they all share the persistence state. Two policies therefore meet when both apply to the same user on the
    same device platform, also on different applications or at different locations. Which applications -First and -Second
    are for, and every other condition, is not compared: they then count as meeting.
    A policy in -Keeper stops a sign-in, for example because it lets only managed devices in, but not to an application that
    it leaves out. A user whom keepers stop everywhere else can only open such an application, so a policy that leaves that
    application out as well does not apply there. A keeper with an application filter, or one that leaves out a word (such as
    Office365) of which not every app is known, does not show what it leaves out, so it stops nothing here. The caller passes only
    keepers that nothing but users, platforms and applications limits.
    A user whose groups or roles cannot be read counts as reached: a collision is then not ruled out.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $First,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Second,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Keeper,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Users
    )
    Write-CAInvTrace 'helper Get-CAInvPolicyCollision'
    if ($First.Count -eq 0 -or $Second.Count -eq 0) { return }
    $excludes = 'conditions.applications.excludeApplications'
    $stops = @($Keeper | Where-Object { $_ -and -not (Test-CAInvPolicyFiltersAppsOut $_) -and @(Get-CAInvProperty -InputObject $_ -Path $excludes -Default @() | Where-Object { $_ -ne 'MicrosoftAdminPortals' -and -not (Test-CAInvObjectId $_) }).Count -eq 0 })
    $policies = @(@($First | ForEach-Object { @{ Policy = $_; Role = 'First' } }) + @($Second | ForEach-Object { @{ Policy = $_; Role = 'Second' } }) + @($stops | ForEach-Object { @{ Policy = $_; Role = 'Keeper' } }))
    $map = ConvertTo-CAInvPlatformMap -Policies @($policies | ForEach-Object { $_.Policy })
    # The empty name is every application that no keeper leaves out.
    $named = @($stops | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path $excludes -Default @() } | Where-Object { $_ } | Select-Object -Unique)
    $applications = @(@('') + $named + @(Get-CAInvSharedApplication -Application $named))
    $groups = @{}
    $roles = @{}
    foreach ($item in $policies) {
        $leftOut = @(Get-CAInvProperty -InputObject $item.Policy -Path $excludes -Default @() | Where-Object { $_ })
        $item.Applies = @(foreach ($application in $applications) {
                $names = @(@($application) + @(Get-CAInvApplicationGroup -Application $application) | Where-Object { $_ })
                # An app that can still be part of Azure management is not surely stopped by a keeper that leaves that group out.
                $maybe = $item.Role -eq 'Keeper' -and $application -and @($leftOut | Where-Object { $_ -in @(Get-CAInvApplicationGroupId) -and (Test-CAInvApplicationMayBePart -Application $application -Group $_) }).Count -gt 0
                -not $maybe -and @($names | Where-Object { $_ -in $leftOut }).Count -eq 0
            })
        $item.Platforms = @($map.Keys | Where-Object { @($map[$_]) -contains $item.Policy })
        $item.Scope = ConvertTo-CAInvUserScope -Policy $item.Policy -Groups $groups -Roles $roles
    }
    # Users to whom the same policies apply are looked at once.
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($user in @($Users | Where-Object { $_ })) {
        $asked = @{ UserId = [string]$user.id; GuestType = Get-CAInvUserGuestType -User $user; Groups = $groups; Roles = $roles }
        $states = @(foreach ($item in $policies) { (Test-CAInvUserInScope -Scope $item.Scope @asked).State })
        if (-not $seen.Add($states -join ',')) { continue }
        foreach ($platform in $map.Keys) {
            $here = @(for ($n = 0; $n -lt $policies.Count; $n++) {
                    # A keeper stops only a user whom it surely applies to.
                    $counts = if ($policies[$n].Role -eq 'Keeper') { $states[$n] -eq 'Covered' } else { $states[$n] -in 'Covered', 'Unknown' }
                    if ($counts -and $policies[$n].Platforms -contains $platform) { $policies[$n] }
                })
            $open = @(for ($n = 0; $n -lt $applications.Count; $n++) { if (@($here | Where-Object { $_.Role -eq 'Keeper' -and $_.Applies[$n] }).Count -eq 0) { $n } })
            $reached = @($here | Where-Object { $item = $_; $item.Role -ne 'Keeper' -and @($open | Where-Object { $item.Applies[$_] }).Count -gt 0 })
            if (@($reached | Where-Object { $_.Role -eq 'Second' }).Count -eq 0) { continue }
            foreach ($item in @($reached | Where-Object { $_.Role -eq 'First' })) { if ($item.Policy -notin $found) { $found.Add($item.Policy) } }
        }
    }
    $found.ToArray()
}

function Get-CAInvUnmanagedSignInKql {
    <#
    .SYNOPSIS
    The last step of a SigninLogs query: Total, and the SignIns and Users from an unmanaged device.
    .DESCRIPTION
    Microsoft Learn (control-access-from-unmanaged-devices): unmanaged is not hybrid joined and not compliant. The log field
    isManaged says something else: it can be false for a hybrid joined device and true for one that is not compliant.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    Write-CAInvTrace 'helper Get-CAInvUnmanagedSignInKql'
    $unmanaged = 'tostring(DeviceDetail.isCompliant) != "true" and not(tostring(DeviceDetail.trustType) has "hybrid")'
    "summarize Total = count(), SignIns = countif($unmanaged), Users = dcountif(UserId, $unmanaged)"
}

function Get-CAInvLearnAppExclusion {
    <#
    .SYNOPSIS
    The app ids that Microsoft Learn recommends to exclude from Conditional Access policies.
    .DESCRIPTION
    Windows Store for Business, for Subscription Activation (Learn, windows-subscription-activation). MicrosoftDefenderATP
    XPlat and Microsoft Defender for Mobile TVM, so that Defender can report the state of a device (Learn,
    mobile-resources-defender-endpoint). With -Guest also Azure AD Identity Governance - Entitlement Management, so that
    guests can request access (Learn, entitlement-management-external-users).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([switch] $Guest)
    Write-CAInvTrace 'helper Get-CAInvLearnAppExclusion'
    '45a330b1-b1ec-4cc1-9161-9f03992aa49f'
    'a0e84e36-b067-4d5c-ab4a-3db38e598ae2'
    'e724aa31-0f56-4018-b8be-f8cb82ca1196'
    if ($Guest) { '810dcf14-1858-4bf2-8134-4c369fa3235b' }
}

function Get-CAInvAcceptedAppText {
    <#
    .SYNOPSIS
    The sentence that names the apps that -Policies exclude and the organization accepted, with the entries that are not valid.
    .DESCRIPTION
    -Accepted is the result of Get-CAInvAcceptedFinding. An app that Microsoft Learn recommends to exclude (-Recommended)
    needs no acceptance and is not named.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [Parameter(Mandatory)] [object] $Accepted,
        [AllowEmptyCollection()] [string[]] $Recommended = @()
    )
    Write-CAInvTrace 'helper Get-CAInvAcceptedAppText'
    # Accepting a group of apps accepts its members (Get-CAInvPolicySlice).
    $partOf = @{}
    foreach ($name in $Accepted.Names) { foreach ($member in @(Get-CAInvApplicationMember -Group $name)) { $partOf[$member] = $name } }
    $excluded = @($Policies | Where-Object { $_ } | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() })
    $apps = @(@($excluded) + @(Get-CAInvSharedApplication -Application $excluded | Where-Object { $Accepted.Names.Contains([string]$_) }) |
            Where-Object { $_ -and $_ -notin $Recommended -and ($Accepted.Names.Contains([string]$_) -or $partOf.ContainsKey([string]$_)) } | Sort-Object -Unique)
    "$(if ($apps.Count -gt 0) { " Accepted in CAInventory.AcceptedFindings: $(@($apps | ForEach-Object { if ($Accepted.Names.Contains([string]$_)) { $_ } else { "$_ (part of $($partOf[[string]$_]))" } }) -join ', ')." })$($Accepted.Note)"
}

function Get-CAInvPolicySlice {
    <#
    .SYNOPSIS
    Per combination of platform and resource the policies that apply to it, when together they leave none out.
    .DESCRIPTION
    The general form of Get-CAInvPlatformSlice. The caller passes only policies that nothing but these dimensions limits.
    -Platform: the platforms of Get-CAInvPlatformSlice. -Application: 'all other resources' (a policy applies when it
    includes All), each resource that one of the policies excludes, except -IgnoreApplication, and, for each application
    filter that excludes apps, 'apps matched by an application filter' (with the rule when there is more than one). A policy
    applies there when it includes All and has no such filter, or when it includes the apps of exactly the same rule. A filter
    of another rule is in Doubt. Without a switch that dimension is not looked at. Slices with the same policies come once.
    Microsoft Learn does not give the id of every app in Office 365 and Azure management. When What If does not say either where an
    excluded application is, it is read in every place that is left (Get-CAInvApplicationReading). The slice of the application then
    has the policies that hold it in at least one place: a user whom they leave open is uncovered wherever the application is. Each
    place comes as a slice of its own, with the application in Doubt; it can have no policies, and a user whom it leaves open is not
    measured, instead of uncovered. The same goes for an application that only a filter can put in a policy or keep out. An excluded group is taken
    apart in its apps (Get-CAInvApplicationPart): each can be left out, or held, by another policy.
    -Missing receives the labels of the slices without a policy. A platform that is open for every resource, and a
    resource that is open on several platforms, comes once.
    .OUTPUTS
    Platform (a label such as 'windows, all other resources'), Policies and Doubt per slice, for Get-CAInvUserCoverage
    -Slices. Nothing when a slice without Doubt has no policy.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [switch] $Platform,
        [switch] $Application,
        # Client apps: a policy for browsers and one for the apps count together, as the platforms do (Device-14).
        [switch] $ClientApp,
        [AllowEmptyCollection()] [AllowNull()] [string[]] $IgnoreApplication = @(),
        [ref] $Missing
    )
    Write-CAInvTrace 'helper Get-CAInvPolicySlice'
    $Policies = @($Policies | Where-Object { $_ })
    # Leaving a group of apps out leaves its members out.
    $IgnoreApplication = @($IgnoreApplication) + @($IgnoreApplication | ForEach-Object { Get-CAInvApplicationMember -Group $_ })
    $platforms = if ($Platform) { ConvertTo-CAInvPlatformMap -Policies $Policies } else { [ordered]@{ '' = $Policies } }
    if ($ClientApp) {
        $clients = ConvertTo-CAInvClientAppMap -Policies $Policies
        $crossed = [ordered]@{}
        foreach ($os in $platforms.Keys) {
            foreach ($client in $clients.Keys) { $crossed[(@($os, $client) | Where-Object { $_ }) -join ', '] = @($platforms[$os] | Where-Object { $clients[$client] -contains $_ }) }
        }
        $platforms = $crossed
    }
    $resources = [ordered]@{}
    # Per app that a policy leaves out through a group: those groups.
    $through = @{}
    $asMember = [ordered]@{}
    $groupIds = @(Get-CAInvApplicationGroupId)
    if ($Application) {
        $all = @($Policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' })
        $resources['all other resources'] = $all
        $excluded = @($Policies | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() } |
                Where-Object { $_ -and $_ -notin $IgnoreApplication } | Sort-Object -Unique)
        $entries = @(ConvertTo-CAInvApplicationMap -Policies $Policies)
        # A group is taken apart in its apps: each of them can be left out, or held, by another policy.
        $items = @(foreach ($item in $excluded) {
                if ($item -notin $groupIds) { @{ App = $item; Of = ''; Label = [string]$item }; continue }
                foreach ($app in @(Get-CAInvApplicationPart -Group $item -Map $entries)) {
                    if ($app -eq $item) { @{ App = $app; Of = $item; Label = [string]$item } }
                    elseif ($app -notin $IgnoreApplication -and $app -notin $excluded) { @{ App = $app; Of = $item; Label = Format-CAInvSharedApplication -Application $app -Excluded $excluded } }
                }
            })
        foreach ($item in $items) {
            if ($resources.Contains($item.Label)) { continue }
            $app = $item.App
            $readings = @(Get-CAInvApplicationReading -Application $app -Of $item.Of -Except $IgnoreApplication -Map $entries)
            # It can only be part of a group that may be left out.
            if ($readings.Count -eq 0) { continue }
            $through[$item.Label] = @(Get-CAInvApplicationGroup -Application $app | Where-Object { $_ -in $excluded })
            $resources[$item.Label] = @($Policies | Where-Object { $policy = $_; @($readings | Where-Object { $_.Policies -contains $policy }).Count -gt 0 })
            if (@($readings | ForEach-Object { @($_.Policies | ForEach-Object id) -join ',' } | Select-Object -Unique).Count -lt 2) { continue }
            # Name only the groups that make a difference, and the policies of which only the application filter decides.
            $plain = @($readings | Where-Object { -not $_.Group } | ForEach-Object { @($_.Policies | ForEach-Object id) -join ',' })
            $groups = @($readings | Where-Object { $_.Group -and (@($_.Policies | ForEach-Object id) -join ',') -notin $plain } | ForEach-Object Group | Select-Object -Unique)
            $filters = @($readings | ForEach-Object Filter | ForEach-Object { [string]$_.displayName } | Select-Object -Unique)
            foreach ($reading in $readings) { $asMember["$app $($asMember.Count)"] = @{ Application = $app; Policies = $reading.Policies; Groups = $groups; Filters = $filters } }
        }
        # Apps that a filter leaves out: a policy for only the apps of the same rule holds them. A filter with another rule may hold them.
        $rule = @{}
        foreach ($policy in $Policies) { $rule[[string]$policy.id] = ([string](Get-CAInvProperty -InputObject $policy -Path 'conditions.applications.applicationFilter.rule' -Default '')).Trim() }
        $leavesOut = @($Policies | Where-Object { Test-CAInvPolicyFiltersAppsOut $_ })
        $rules = @($leavesOut | ForEach-Object { $rule[[string]$_.id] } | Select-Object -Unique)
        foreach ($text in $rules) {
            $certain = @($Policies | Where-Object { $_ -notin $leavesOut -and ($_ -in $all -or $rule[[string]$_.id] -ceq $text) })
            # A filter that only takes apps out of a policy for named apps never adds these.
            $maybe = @($Policies | Where-Object { $_ -notin $certain -and $rule[[string]$_.id] -and $rule[[string]$_.id] -cne $text -and ($_ -in $all -or $_ -notin $leavesOut) })
            $label = "apps matched by an application filter$(if ($rules.Count -gt 1) { " ($text)" })"
            $resources[$label] = @($Policies | Where-Object { $_ -in $certain -or $_ -in $maybe })
            if ($maybe.Count -gt 0) { $asMember[$label] = @{ Application = "group that matches the filter '$text'"; Policies = $certain; Groups = @(); Filters = @($maybe | ForEach-Object { [string]$_.displayName }) } }
        }
    }
    else { $resources[''] = $Policies }

    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $open = [System.Collections.Generic.List[object]]::new()
    $slices = [System.Collections.Generic.List[object]]::new()
    foreach ($os in $platforms.Keys) {
        foreach ($resource in $resources.Keys) {
            $label = @($os, $resource | Where-Object { $_ }) -join ', '
            if (-not $label) { $label = 'all sign-ins' }
            $inResource = @($resources[$resource])
            $hits = @($platforms[$os] | Where-Object { $inResource -contains $_ })
            if ($hits.Count -eq 0) {
                $open.Add([pscustomobject]@{ Platform = $os; Resource = $resource; Label = $label }); continue
            }
            if ($seen.Add(@($hits | ForEach-Object { [string]$_.id }) -join ',')) { $slices.Add([pscustomobject]@{ Platform = $label; Policies = $hits; Doubt = '' }) }
        }
    }
    foreach ($os in $platforms.Keys) {
        foreach ($key in $asMember.Keys) {
            $app = $asMember[$key].Application
            $inGroup = @($asMember[$key].Policies)
            $hits = @($platforms[$os] | Where-Object { $inGroup -contains $_ })
            # The same policies as in a slice before this one ask nothing new of a user.
            if ($seen.Add(@($hits | ForEach-Object { [string]$_.id }) -join ',')) { $slices.Add([pscustomobject]@{ Platform = (@($os, $app | Where-Object { $_ }) -join ', '); Policies = $hits; Doubt = $app; DoubtGroup = @($asMember[$key].Groups | ForEach-Object { (Read-CAInvApplicationGroup)[$_].name }) -join ' or '; DoubtFilter = $asMember[$key].Filters }) }
        }
    }
    if ($Missing) {
        # A platform that is open for every resource comes once; the rest comes once per resource, with its platforms.
        $whole = @($platforms.Keys | Where-Object { $os = $_; $os -and @($open | Where-Object Platform -eq $os).Count -eq $resources.Count })
        # When a whole group of apps is open, its apps are not named again. Of a group of which every app is known, all its apps say so.
        $named = @(foreach ($os in $platforms.Keys) {
                if ($os -in $whole) { continue }
                $here = @($open | Where-Object Platform -EQ $os)
                $openGroups = @($groupIds | Where-Object { $_ -in $excluded } | Where-Object {
                        $group = $_
                        if ((Read-CAInvApplicationGroup)[$group].open) { return $here.Resource -contains $group }
                        $apps = @($resources.Keys | Where-Object { $through[$_] -contains $group })
                        $apps.Count -gt 0 -and @($apps | Where-Object { $_ -notin $here.Resource }).Count -eq 0
                    })
                $told = @{}
                foreach ($item in $here) {
                    $of = @($through[$item.Resource] | Where-Object { $_ -in $openGroups })
                    # An app that a policy names itself keeps its own name.
                    if ($of.Count -eq 0 -or $item.Resource -in $excluded) { $item; continue }
                    if ($of[0] -in $here.Resource -or $told[$of[0]]) { continue }
                    $told[$of[0]] = $true
                    [pscustomobject]@{ Platform = $os; Resource = $of[0]; Label = @($os, $of[0] | Where-Object { $_ }) -join ', ' }
                }
            })
        $Missing.Value = @(
            $whole
            foreach ($group in @($named | Group-Object -Property Resource)) {
                $first = $group.Group[0]
                if ($group.Count -eq 1) { $first.Label }
                    elseif ($group.Count -eq $platforms.Count) { $first.Resource }
                    else { "$($first.Resource) on $(@($group.Group | ForEach-Object Platform) -join ', ')" }
            }
        )
    }
    if ($open.Count -eq 0) { $slices }
}

function Get-CAInvUnmanagedAccessPolicy {
    <#
    .SYNOPSIS
    The enabled policies that keep unmanaged devices away from an application, by how sure that is.
    .DESCRIPTION
    A user covered by one of the Proven policies has no session on an unmanaged device, so a check about such sessions
    counts the user as covered. -Application holds 'All' or appIds (Test-CAInvPolicyIncludesApplication); the policy must
    include each of them. An application filter can leave out or add a given appId, which the policy does not show, so
    such a policy is Unclear. -Browser is for a check about web sessions: a policy for only the browser then counts too.
    .OUTPUTS
    Proven (applies to every unmanaged device), Unclear (Get-CAInvUnmanagedDeviceReach gives Part or Unknown, or an
    application filter decides) and Narrowed (another condition limits it to part of the sign-ins).
    ProvenPlatform and UnclearPlatform are the Narrowed ones that only device platforms limit, for Get-CAInvPlatformSlice.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [string[]] $Application = @('All'),
        [switch] $Browser
    )
    Write-CAInvTrace 'helper Get-CAInvUnmanagedAccessPolicy'
    $allow = @('DeviceFilter') + @(if ($Browser) { 'ClientApps' })
    $matching = @($Policies | Where-Object {
            $_ -and (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyKeepsUnmanagedOut $_) -and
            ((Test-CAInvPolicyModernClients $_) -or ($Browser -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.clientAppTypes' -Default @()) -contains 'browser' -and
                -not [string](Get-CAInvProperty -InputObject $_ -Path 'conditions.authenticationFlows.transferMethods' -Default ''))) -and
            @(foreach ($app in $Application) { (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $app) -or ($app -ne 'All' -and (Test-CAInvPolicyMayIncludeApplication -Policy $_ -Application $app)) }) -notcontains $false
        } | ForEach-Object {
            $policy = $_
            $hidden = @($Application | Where-Object { $_ -ne 'All' -and (Test-CAInvPolicyMayIncludeApplication -Policy $policy -Application $_) }).Count -gt 0
            [pscustomobject]@{
                Policy = $_; Reach = (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach; Hidden = $hidden
                Narrow = @(Get-CAInvPolicyNarrowing -Policy $_ -Allow $allow).Count -gt 0
                ByPlatform = @(Get-CAInvPolicyNarrowing -Policy $_ -Allow ($allow + 'Platforms')).Count -eq 0
            }
        } | Where-Object Reach -NE 'None')
    [pscustomobject]@{
        Proven   = @($matching | Where-Object { -not $_.Narrow -and $_.Reach -eq 'All' -and -not $_.Hidden } | ForEach-Object Policy)
        Unclear  = @($matching | Where-Object { -not $_.Narrow -and ($_.Reach -ne 'All' -or $_.Hidden) } | ForEach-Object Policy)
        Narrowed = @($matching | Where-Object Narrow | ForEach-Object Policy)
        ProvenPlatform  = @($matching | Where-Object { $_.Narrow -and $_.ByPlatform -and $_.Reach -eq 'All' -and -not $_.Hidden } | ForEach-Object Policy)
        UnclearPlatform = @($matching | Where-Object { $_.Narrow -and $_.ByPlatform -and ($_.Reach -ne 'All' -or $_.Hidden) } | ForEach-Object Policy)
    }
}

function Get-CAInvSignInFact {
    <#
    .SYNOPSIS
    An extra fact from Log Analytics next to a verdict. It never decides the verdict and never stops a check.
    .DESCRIPTION
    Runs -Query, in which {days} is replaced by CAInventory.ImpactLookbackDays. Without a workspace, without access or
    without the table, Read is false and Reason says why, so a check never shows a failed read as "no use".
    .OUTPUTS
    Read, Rows, Days and Reason.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Query)
    Write-CAInvTrace 'helper Get-CAInvSignInFact'
    $days = 14
    try {
        $days = [int](Get-MtSetting -Name 'CAInventory.ImpactLookbackDays' -Default 14)
        if ($days -lt 1 -or $days -gt 30) { throw 'CAInventory.ImpactLookbackDays must be a whole number of days between 1 and 30.' }
        [pscustomobject]@{ Read = $true; Rows = @(Read-CAInvLogAnalytics -Query $Query.Replace('{days}', [string]$days)); Days = $days; Reason = '' }
    }
    catch {
        Write-CAInvTrace "sign-in fact not read error=$($_.Exception.Message)"
        [pscustomobject]@{ Read = $false; Rows = @(); Days = $days; Reason = [string]$_.Exception.Message }
    }
}

function Get-CAInvSessionControlFact {
    <#
    .SYNOPSIS
    One sentence on how often Defender for Cloud Apps session controls acted, or '' when nothing was read or acted.
    .DESCRIPTION
    An extra fact from CloudAppEvents through Get-CAInvSignInFact. It never decides a verdict.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    Write-CAInvTrace 'helper Get-CAInvSessionControlFact'
    $fact = Get-CAInvSignInFact -Query 'CloudAppEvents | where TimeGenerated > ago({days}d) | where AuditSource has "session control" | summarize Events = count(), Apps = dcount(Application)'
    if (-not $fact.Read -or $fact.Rows.Count -eq 0) { return '' }
    $events = [int](Get-CAInvProperty $fact.Rows[0] 'Events' 0)
    if ($events -le 0) { return '' }
    " Session controls acted on $(Format-CAInvCount $events 'event') in $(Format-CAInvCount ([int](Get-CAInvProperty $fact.Rows[0] 'Apps' 0)) 'app') in the last $($fact.Days) days, which does not prove coverage."
}
