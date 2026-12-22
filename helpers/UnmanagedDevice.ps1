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
    if (Test-CAInvPolicyBlocks $Policy) { return $true }
    $controls = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ })
    $managed = @($controls | Where-Object { $_ -in 'compliantDevice', 'domainJoinedDevice' })
    if ($managed.Count -eq 0) { return $false }
    if ([string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default 'AND') -ne 'OR') { return $true }
    $other = $controls.Count - $managed.Count
    foreach ($path in 'grantControls.termsOfUse', 'grantControls.customAuthenticationFactors') {
        $other += @(Get-CAInvProperty -InputObject $Policy -Path $path -Default @() | Where-Object { $_ }).Count
    }
    if ([string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.authenticationStrength.id' -Default '')) { $other++ }
    $other -eq 0
}

function Test-CAInvPolicyFiltersAppsOut {
    <#
    .SYNOPSIS
    True when an application filter excludes apps from the policy; the policy does not show which ones.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    [string](Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.applicationFilter.mode' -Default '') -eq 'exclude'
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
    $sets = @(foreach ($policy in @($Policies | Where-Object { $_ })) {
            $include = @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.includePlatforms' -Default @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
            $exclude = @(@(Get-CAInvProperty -InputObject $policy -Path 'conditions.platforms.excludePlatforms' -Default @()) -join ',' -split '[,\s]+' | Where-Object { $_ })
            [pscustomobject]@{ Policy = $policy; All = $include.Count -eq 0 -or $include -contains 'all'; Include = $include; Exclude = $exclude }
        })
    if ($sets.Count -eq 0) { return }
    $platforms = @(@('android', 'iOS', 'windows', 'windowsPhone', 'macOS', 'linux', 'not recognized') + @($sets.Include) + @($sets.Exclude) |
            Where-Object { $_ -and $_ -notin 'all', 'none' } | Sort-Object -Unique)
    $slices = @(foreach ($platform in $platforms) {
            $hits = @($sets | Where-Object { ($_.All -or $_.Include -contains $platform) -and $_.Exclude -notcontains $platform -and $_.Exclude -notcontains 'all' } | ForEach-Object Policy)
            if ($hits.Count -eq 0) { return }
            [pscustomobject]@{ Platform = $platform; Policies = $hits }
        })
    $slices
}

function Get-CAInvUnmanagedAccessPolicy {
    <#
    .SYNOPSIS
    The enabled policies that keep unmanaged devices away from an application, by how sure that is.
    .DESCRIPTION
    A user covered by one of the Proven policies has no session on an unmanaged device, so a check about such sessions
    counts the user as covered. -Application holds 'All' or appIds (Test-CAInvPolicyIncludesApplication); the policy must
    include each of them. An application filter that excludes apps can leave out a given appId, which the policy does
    not show, so such a policy is Unclear.
    .OUTPUTS
    Proven (applies to every unmanaged device), Unclear (Get-CAInvUnmanagedDeviceReach gives Part or Unknown, or an
    application filter excludes apps) and Narrowed (another condition limits it to part of the sign-ins).
    ProvenPlatform and UnclearPlatform are the Narrowed ones that only device platforms limit, for Get-CAInvPlatformSlice.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [string[]] $Application = @('All')
    )
    Write-CAInvTrace 'helper Get-CAInvUnmanagedAccessPolicy'
    $matching = @($Policies | Where-Object {
            $_ -and (Test-CAInvPolicyEnabled $_) -and (Test-CAInvPolicyModernClients $_) -and (Test-CAInvPolicyKeepsUnmanagedOut $_) -and
            @(foreach ($app in $Application) { Test-CAInvPolicyIncludesApplication -Policy $_ -Application $app }) -notcontains $false
        } | ForEach-Object {
            $hidden = @($Application | Where-Object { $_ -ne 'All' }).Count -gt 0 -and (Test-CAInvPolicyFiltersAppsOut $_)
            [pscustomobject]@{
                Policy = $_; Reach = (Get-CAInvUnmanagedDeviceReach -Policy $_).Reach; Hidden = $hidden
                Narrow = @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter).Count -gt 0
                ByPlatform = @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter, Platforms).Count -eq 0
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
