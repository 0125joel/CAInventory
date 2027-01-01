function Format-CAInvFix {
    <#
    .SYNOPSIS
    The text of the How to fix tab for one result: the goal, the steps, the values to set and what to watch out for.
    .DESCRIPTION
    Holds only what the result found, so a reader never has to pick a cause. Names of policies and users go in through
    Format-CAInvFixName, because they can hold markdown.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # One sentence: the end state that makes the check pass.
        [Parameter(Mandatory)] [string] $Goal,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Steps,
        # Setting -> value, for a policy to create.
        [AllowNull()] [System.Collections.IDictionary] $Settings,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $WatchOut,
        # Link text -> address on Microsoft Learn.
        [AllowNull()] [System.Collections.IDictionary] $Link
    )
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add("**Fix:** $Goal")
    $number = 0
    $lines = @(foreach ($step in @($Steps | Where-Object { $_ })) { $number++; "$number. $step" })
    if ($lines.Count -gt 0) { $parts.Add($lines -join "`n") }
    if ($Settings -and $Settings.Count -gt 0) {
        $rows = @(foreach ($key in $Settings.Keys) { "| $key | $($Settings[$key]) |" })
        $parts.Add((@('| Setting | Value |', '| --- | --- |') + $rows) -join "`n")
    }
    $notes = @($WatchOut | Where-Object { $_ })
    if ($notes.Count -eq 1) { $parts.Add("**Watch out:** $($notes[0])") }
    elseif ($notes.Count -gt 1) { $parts.Add("**Watch out:**`n`n$(@($notes | ForEach-Object { "- $_" }) -join "`n")") }
    if ($Link) { $parts.Add("See $(@(foreach ($text in $Link.Keys) { "[$text]($($Link[$text]))" }) -join ' and ').") }
    $parts -join "`n`n"
}

function Format-CAInvFixName {
    <#
    .SYNOPSIS
    Names in bold for a step: 'A, B and 3 more', escaped so that a name cannot break the markdown.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyCollection()] [string[]] $Name, [int] $Max = 3)
    $names = @($Name | Where-Object { $_ } | Select-Object -Unique)
    $text = @($names | Select-Object -First $Max | ForEach-Object { "**$(ConvertTo-CAInvMarkdownCell $_)**" }) -join ', '
    if ($names.Count -gt $Max) { $text += " and $($names.Count - $Max) more" }
    $text
}

function Get-CAInvReadFix {
    <#
    .SYNOPSIS
    The How to fix text for a result that was not measured because a read failed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string[]] $Permission)
    Write-CAInvTrace 'helper Get-CAInvReadFix'
    Format-CAInvFix -Goal 'let the check read the data that the finding names.' -Steps @(
        "Give the account or app that runs Maester these Microsoft Graph permissions: $(@($Permission | ForEach-Object { '`{0}`' -f $_ }) -join ', ')."
        'Connect again and run the test again. If the permissions were already there, the read failed for another reason, such as throttling: try again later.'
    )
}

function Get-CAInvTestAbout {
    <#
    .SYNOPSIS
    The explanation of a check from its .md file, without the How to fix section, or '' when it cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $CheckId)
    Write-CAInvTrace 'helper Get-CAInvTestAbout'
    if ($CheckId -notmatch '^[A-Za-z]+-\d{2}$') { return '' }
    try { $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot "../tests/Test.MP.CA.Inv.$CheckId.md") -Raw -ErrorAction Stop }
    catch { return '' }
    (($text -split '<!--- Results --->', 2)[0] -split '(?m)^## How to fix\s*$', 2)[0].Trim()
}

function Get-CAInvPolicyEvidence {
    <#
    .SYNOPSIS
    The fields of Conditional Access policies that decide a check, as Microsoft Graph returned them, for the raw data.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policy)
    Write-CAInvTrace 'helper Get-CAInvPolicyEvidence'
    foreach ($item in @($Policy | Where-Object { $_ })) {
        $row = [ordered]@{}
        foreach ($name in 'id', 'displayName', 'state', 'conditions', 'grantControls', 'sessionControls') { $row[$name] = Get-CAInvProperty -InputObject $item -Path $name -Default $null }
        [pscustomobject]$row
    }
}

function Get-CAInvCoverageWatchOut {
    <#
    .SYNOPSIS
    What to watch out for before a policy is changed for the users that a Get-CAInvUserCoverage result leaves open.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowNull()] [object] $Coverage,
        # The steps come from Get-CAInvCoverageStep, which already names the Global Administrators.
        [switch] $WithStep
    )
    Write-CAInvTrace 'helper Get-CAInvCoverageWatchOut'
    if (-not $Coverage) { return }
    if ($Coverage.Uncovered.Count -gt 0 -and -not $Coverage.EmergencyConfigured) {
        $setting = 'set `CAInventory.EmergencyAccountUpn`, so the check can tell them apart'
        if ($Coverage.CandidatesError) { "No emergency accounts are configured, and the Global Administrators could not be read. Exclude your emergency accounts from the policy and $setting." }
        elseif ($Coverage.MaybeEmergency -gt 0) { if (-not $WithStep) { "$($Coverage.MaybeEmergency) of the users not covered $(if ($Coverage.MaybeEmergency -eq 1) { 'is a Global Administrator' } else { 'are Global Administrators' }), and no emergency accounts are configured. Exclude yours from the policy and $setting." } }
        else { "No emergency accounts are configured. Exclude yours from the policy and $setting." }
    }
    if ($Coverage.CustomRolePolicies.Count -gt 0) { "$(Format-CAInvFixName $Coverage.CustomRolePolicies) $(if ($Coverage.CustomRolePolicies.Count -eq 1) { 'targets' } else { 'target' }) a custom role. Conditional Access ignores custom roles: include the users or a group instead." }
}

function Get-CAInvCoverageSkipFix {
    <#
    .SYNOPSIS
    The How to fix text for a coverage that could not be fully measured (Verdict Skipped of Get-CAInvUserCoverage).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Coverage, [Parameter(Mandatory)] [string[]] $Permission)
    Write-CAInvTrace 'helper Get-CAInvCoverageSkipFix'
    if ($Coverage.Total -eq 0) { return 'Nothing to fix: there is no user to judge.' }
    $steps = [System.Collections.Generic.List[string]]::new()
    if ($Coverage.Uncovered.Count -gt 0) {
        $steps.Add('Are the users in the table that no policy covers your emergency accounts? Then set them in `CAInventory.EmergencyAccountUpn`. If not, bring them under the policy.')
    }
    foreach ($step in @(Get-CAInvUnknownStep -Coverage $Coverage -Permission $Permission)) { $steps.Add($step) }
    $steps.Add('Run the test again.')
    Format-CAInvFix -Goal 'give the check what it needs to judge the users in the table.' -Steps $steps
}

function Get-CAInvUnknownStep {
    <#
    .SYNOPSIS
    The steps for the users of a Get-CAInvUserCoverage result that are marked Unknown, by what could not be decided.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [object] $Coverage, [Parameter(Mandatory)] [string[]] $Permission)
    Write-CAInvTrace 'helper Get-CAInvUnknownStep'
    $vias = @($Coverage.Unknown | Where-Object { $_ } | ForEach-Object { $_.Unknown.Via } | Select-Object -Unique)
    if ($vias -contains 'application') {
        $doubts = @($Coverage.Unknown | Where-Object { $_ } | ForEach-Object Unknown)
        $groups = @($doubts | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'Group' -Default '' } | Where-Object { $_ } | Select-Object -Unique) -join ' or '
        $filters = @($doubts | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'Filter' -Default @() } | Select-Object -Unique)
        $ask = @(if ($groups) { "whether it is part of $groups" }; if ($filters.Count -gt 0) { "whether the application filter of $(Format-CAInvFixName $filters) matches it" }) -join ' and '
        $note = Get-CAInvWhatIfNote
        "Look at the application that the table names, and find out $ask. A policy that names the application itself covers it either way, and so does no longer excluding it.$(if ($note) { " $($note.TrimEnd('.'))." })"
    }
    if ($vias -contains 'tenant') { 'Check by hand the external users in the table: a policy includes or excludes them only for specific tenants, and Graph does not give their home tenant.' }
    if ($vias -contains 'combination') { 'Use one policy for every location, or name fewer locations in the policies: this check cannot compare this many combinations.' }
    if (@($vias | Where-Object { $_ -notin 'application', 'tenant', 'combination' }).Count -gt 0) {
        "Give the account or app that runs Maester these Microsoft Graph permissions: $(@($Permission | ForEach-Object { '`{0}`' -f $_ }) -join ', ')."
    }
}

function Get-CAInvCoverageStep {
    <#
    .SYNOPSIS
    The steps that bring the uncovered users of a Get-CAInvUserCoverage result under the policies that already count.
    .DESCRIPTION
    Which policies those are comes from Get-CAInvCoverageRoute, so after the steps the check passes for these users.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [object] $Coverage,
        # Only these policies may be changed, so none with an empty list. Without it: every policy that counts.
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        # The check wants a block, such as for device code flow. Otherwise a policy that blocks is never one to add users to.
        [switch] $Block,
        # Names of policies that would count once they are on.
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Ready,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Permission,
        # The users are guests, which a policy can also include by guest type.
        [switch] $Guest,
        # The fix shows a table with the values of a policy to create.
        [switch] $HasSettings,
        # The check asks for a managed device, so a policy that requires one is what the users need.
        [switch] $ManagedDevice
    )
    Write-CAInvTrace 'helper Get-CAInvCoverageStep'
    $readyNames = @($Ready | Where-Object { $_ })
    # A Global Administrator stays excluded, until the settings tell which accounts are the emergency accounts.
    $maybe = @(Get-CAInvProperty $Coverage 'MaybeEmergencyId' @())
    $open = @($Coverage.Uncovered | Where-Object { [string]$_.Id -notin $maybe })
    if ($maybe.Count -gt 0) { "First set your emergency accounts in ``CAInventory.EmergencyAccountUpn``, and keep them excluded: none are configured, and $(if ($maybe.Count -eq 1) { '1 user in the table is a Global Administrator.' } else { "$($maybe.Count) users in the table are Global Administrators." })" }
    if ($open.Count -eq 0) { return }
    # The first 500 users are enough to tell which policies are involved.
    $routes = @(Get-CAInvCoverageRoute -Coverage $Coverage -User @($open | Select-Object -First 500) -Policies $Policies -Block:$Block -ManagedDevice:$ManagedDevice)
    if (@($routes | Where-Object { $_.Open.Count -gt 0 -or $_.Add.Count -gt 0 -or -not $_.Found }).Count -gt 0) { 'Use **What If** for one of these users to see which policies apply to them now.' }
    # Who a step is about: the guests or the members when that is the difference, and otherwise the names.
    function Get-Who($Part) {
        $guests = @($Part | Where-Object { Get-CAInvUserGuestType -User $_.User.User })
        $others = @($routes | Where-Object { $_ -notin $Part })
        $otherGuests = @($others | Where-Object { Get-CAInvUserGuestType -User $_.User.User })
        if ($guests.Count -eq $Part.Count -and $otherGuests.Count -eq 0) { return 'the guests in the table' }
        if ($guests.Count -eq 0 -and $otherGuests.Count -eq $others.Count) { return 'the members in the table, not the guests' }
        # A person's own and admin account often share a display name; then the sign-in name comes with it.
        $double = @($routes | ForEach-Object { [string]$_.User.User.displayName } | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name)
        Format-CAInvFixName @($Part | ForEach-Object { if ($_.User.User.displayName -and $_.User.User.displayName -notin $double) { $_.User.User.displayName } else { Format-CAInvUserName $_.User.User } }) -Max 10
    }
    function Get-DeviceNote($Part) {
        $device = @($Part.Device | Where-Object { $_ } | Sort-Object -Unique)
        if ($device.Count -gt 0) { " Check first that they have a managed device: $(Format-CAInvFixName $device) $(if ($device.Count -eq 1) { 'requires' } else { 'require' }) one too, so without it they are locked out." }
    }

    # Users who need the same policies share a step.
    $leaving = @($routes | Where-Object { $_.Open.Count -gt 0 })
    $joining = @($routes | Where-Object { $_.Add.Count -gt 0 -or -not $_.Found } | Group-Object { "$($_.Found)|$($_.Add -join '|')" } | Sort-Object Count -Descending)
    $exits = @($leaving | Group-Object { $_.Open -join '|' } | Sort-Object Count -Descending)
    $groupNote = ' Is a group excluded? Take only these users out of it: without the exclusion every member falls under the policy.'
    foreach ($group in $exits) {
        $from = @($group.Group[0].Open)
        # The table names the policy per user, so the count is enough, unless it names this policy for someone who needs another step.
        $alike = @($routes | Where-Object { $_ -notin $group.Group -and @(Get-CAInvProperty $_.User 'Exclusions' @() | Where-Object { $_.Policy -in $from }).Count -gt 0 }).Count -gt 0
        $many = if ($alike) { Get-Who $group.Group }
            elseif ($open.Count -gt $routes.Count) { 'the users in it' } else { Format-CAInvCount $group.Count 'user' }
        "Open $(if ($from.Count -gt 1) { 'each of ' })$(Format-CAInvFixName $from) and remove the exclusion that the table names, for $many.$(Get-DeviceNote $group.Group)$(if (@($group.Group | Where-Object Group).Count -gt 0) { $groupNote; $groupNote = '' })"
    }
    foreach ($group in $joining) {
        $names = @($group.Group[0].Add)
        $who = if ($group.Count -eq $routes.Count) { 'the users marked **Not covered**' }
            elseif ($joining.Count -eq 1 -and @($group.Group | Where-Object { @(Get-CAInvProperty $_.User 'Exclusions' @()).Count -gt 0 }).Count -eq 0 -and $group.Count + $leaving.Count -eq $routes.Count) { 'the other users marked **Not covered**' }
            else { Get-Who $group.Group }
        if ($readyNames.Count -gt 0) { "Does $(Format-CAInvFixName $readyNames) include $who`? Check its impact in **Report-only** and set it to **On**." }
        if ($names.Count -gt 0) { "$(if ($readyNames.Count -gt 0) { 'Otherwise add them' } else { "Add $who" }) to $(if ($names.Count -gt 1) { 'each of ' })$(Format-CAInvFixName $names), through a $(if ($Guest) { 'guest type or group' } else { 'group' }) that the policy includes.$(Get-DeviceNote $group.Group)" }
        else {
            $blocks = @($Policies | Where-Object { $_ -and -not $Block -and (Test-CAInvPolicyBlocks $_) } | ForEach-Object { [string]$_.displayName })
            "$(if ($readyNames.Count -gt 0) { 'Otherwise create' } else { 'Create' }) a policy for $who$(if ($HasSettings) { ' with the values in the table' } else { ' that asks what **Expected** in the finding says' }). Start in **Report-only**, then set it to **On**.$(if ($blocks.Count -gt 0) { " Do not use $(Format-CAInvFixName $blocks) for them: a policy that blocks shuts them out." })"
        }
    }
    # Adding a user to a policy that blocks a platform or an application is a choice of its own.
    $stops = @($routes.Blocked | Where-Object { $_ } | Sort-Object -Unique)
    if ($stops.Count -gt 0) { "$(Format-CAInvFixName $stops) $(if ($stops.Count -eq 1) { 'does' } else { 'do' }) not stop $(if ($joining.Count + $leaving.Count -eq 0) { 'these users' } else { 'every user in the table' }) where it blocks others. Do they need access there? Then create a policy for that part that asks what **Expected** says. If not, bring them under the block." }
    if ($Permission) { Get-CAInvUnknownStep -Coverage $Coverage -Permission $Permission }
}

function Get-CAInvPolicyFix {
    <#
    .SYNOPSIS
    The How to fix text when no Conditional Access policy counts for a check: change the one that is there, or create one.
    .DESCRIPTION
    In this order: a policy that would count once it is on (-Ready), a policy next to one that is on but narrowed
    (-Narrowed), and otherwise a policy to create with the values in -Settings. Only one of the three is shown.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        # The end state when a policy must be created, such as 'create a policy that blocks device code flow for all users.'
        [Parameter(Mandatory)] [string] $Goal,
        # Setting -> value for the policy to create.
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Settings,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Narrowed,
        [AllowNull()] [AllowEmptyCollection()] [string[]] $Ready,
        # A step that must be done first, such as enrolling devices.
        [string] $First,
        [AllowNull()] [string[]] $WatchOut,
        [AllowNull()] [System.Collections.IDictionary] $Link
    )
    Write-CAInvTrace 'helper Get-CAInvPolicyFix'
    $narrowedNames = @($Narrowed | Where-Object { $_ })
    $readyNames = @($Ready | Where-Object { $_ })
    if ($readyNames.Count -gt 0) {
        return Format-CAInvFix -Goal "switch on a policy you already have: $(Format-CAInvFixName $readyNames)." -Steps @(
            $First
            "Go to **Entra ID** > **Conditional Access** > **Policies** and open $(Format-CAInvFixName $readyNames)."
            'Check that it includes everyone it should and excludes your emergency accounts. Set it to **Report-only** if it is off.'
            'Use **Policy impact** to see whose sign-ins it would change.'
            'Set the policy to **On**.'
        ) -WatchOut $WatchOut -Link $Link
    }
    if ($narrowedNames.Count -gt 0) {
        # Removing the condition from a policy that is on would hit everybody in it at once, and it may be there on purpose.
        return Format-CAInvFix -Goal $Goal -Steps @(
            $First
            "Leave $(Format-CAInvFixName $narrowedNames) as $(if ($narrowedNames.Count -eq 1) { 'it is: it applies' } else { 'they are: they apply' }) to only a part of the sign-ins."
            'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table, without that condition.'
            'Leave the new policy in **Report-only** and use **Policy impact** to see whose sign-ins it would change.'
            'Set the new policy to **On**.'
        ) -Settings $Settings -WatchOut $WatchOut -Link $Link
    }
    Format-CAInvFix -Goal $Goal -Steps @(
        $First
        'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table.'
        'Leave the policy in **Report-only** and use **Policy impact** to see whose sign-ins it would change.'
        'Set the policy to **On**.'
    ) -Settings $Settings -WatchOut $WatchOut -Link $Link
}

function Get-CAInvLicenseFix {
    <#
    .SYNOPSIS
    The How to fix text for a check that needs a license the tenant does not have.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $License)
    Write-CAInvTrace 'helper Get-CAInvLicenseFix'
    "Nothing to fix without a license: this check needs $License. With the license, run the test again."
}

function Get-CAInvSettingFix {
    <#
    .SYNOPSIS
    The How to fix text for a check that needs a setting in maester-config.json, with an example value.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Name,
        # The value as it stands in the JSON file, quotes and brackets included.
        [Parameter(Mandatory)] [string] $Example,
        [Parameter(Mandatory)] [string] $Goal
    )
    Write-CAInvTrace 'helper Get-CAInvSettingFix'
    Format-CAInvFix -Goal $Goal -Steps @(
        ('Set `{0}` under **GlobalSettings** in your `maester-config.json`, for example `"{0}": {1}`.' -f $Name, $Example)
        'Run the test again.'
    ) -Link ([ordered]@{ 'Configuration' = 'https://github.com/0125joel/CAInventory/blob/main/docs/configuration.md' })
}
