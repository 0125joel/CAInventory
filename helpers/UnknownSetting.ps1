function Get-CAInvKnownSetting {
    <#
    .SYNOPSIS
    The properties of a policy that this pack knows (config/ca-options.json), and the values of the few whose value it has to know.
    .DESCRIPTION
    An option that Microsoft does not document (graph 'undocumented') is not known: the pack cannot say what it does.
    Word: the words that a list of users or apps can hold besides ids, such as All and Office365.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    if ($script:CAInvKnownSetting) { return $script:CAInvKnownSetting }
    $config = Read-CAInvConfig -Name 'ca-options'
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $known = @{ Path = [System.Collections.Generic.HashSet[string]]::new($ignoreCase); Parent = [System.Collections.Generic.HashSet[string]]::new($ignoreCase); Value = @{}; Word = @{} }
    $documented = @($config.options | Where-Object { $_.graph -ne 'undocumented' })
    foreach ($path in @($documented | ForEach-Object path) + @($config.properties)) {
        [void]$known.Path.Add($path)
        $parts = $path -split '\.'
        for ($n = 1; $n -lt $parts.Count; $n++) { [void]$known.Parent.Add(($parts[0..($n - 1)] -join '.')) }
    }
    $byValue = 'state', 'grantControls.operator', 'grantControls.builtInControls', 'conditions.applications.applicationFilter.mode', 'conditions.devices.deviceFilter.mode',
        'conditions.platforms.includePlatforms', 'conditions.clientAppTypes', 'conditions.users.includeGuestsOrExternalUsers.guestOrExternalUserTypes', 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes',
        'sessionControls.signInFrequency.type', 'sessionControls.persistentBrowser.mode'
    foreach ($path in $byValue) { $known.Value[$path] = @($documented | Where-Object path -EQ $path | ForEach-Object { [string]$_.value }) }
    foreach ($list in 'users.{0}Users', 'applications.{0}Applications') {
        $words = @($documented | Where-Object { $_.path -in "conditions.$($list -f 'include')", "conditions.$($list -f 'exclude')" } | ForEach-Object { [string]$_.value } | Where-Object { $_ })
        foreach ($side in 'include', 'exclude') { $known.Word["conditions.$($list -f $side)"] = $words }
    }
    $script:CAInvKnownSetting = $known
    $known
}

function Get-CAInvUnknownSetting {
    <#
    .SYNOPSIS
    What a policy sets that this pack does not know: a property with a value, a word for a group of users or apps, or a
    value of one of the settings whose value it has to know (Get-CAInvKnownSetting), such as the state and the operator.
    .OUTPUTS
    Path (such as conditions.users.userFilter), Value and Name (the path, with the value when only the value is not known).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [object] $Policy)
    if ($null -eq $Policy) { return }
    $known = Get-CAInvKnownSetting
    $open = [System.Collections.Generic.Queue[object]]::new()
    $open.Enqueue(@('', $Policy))
    while ($open.Count -gt 0) {
        $prefix, $object = $open.Dequeue()
        $isMap = $object -is [System.Collections.IDictionary]
        foreach ($name in $(if ($isMap) { @($object.Keys) } else { @($object.PSObject.Properties.Name) })) {
            $value = if ($isMap) { $object[$name] } else { $object.PSObject.Properties[$name].Value }
            # caiInv: a mark of this pack itself (ConvertTo-CAInvPolicyView).
            if ($null -eq $value -or $name -like '*@odata*' -or $name -like 'caiInv*') { continue }
            $path = if ($prefix) { "$prefix.$name" } else { $name }
            if ($known.Value.ContainsKey($path)) {
                # Graph gives the guest types as one text with commas.
                $values = @(@($value) | ForEach-Object { [string]$_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'none' })
                $new = @($values | Where-Object { $_ -notin $known.Value[$path] })
                # A platform or client app that is not known only adds sign-ins to the known ones next to it.
                if ($path -match '\.(includePlatforms|clientAppTypes)$' -and $new.Count -lt $values.Count) { continue }
                foreach ($item in $new) { [pscustomobject]@{ Path = $path; Value = $item; Name = "$path=$item" } }
            }
            elseif ($known.Word.ContainsKey($path)) {
                # A GUID is a user or an app, anything else is a word of Microsoft. With All in it, nothing can be added to what a policy includes.
                if ($path -like '*.include*' -and @($value) -contains 'All') { continue }
                foreach ($item in @($value | Where-Object { $_ -and -not (Test-CAInvObjectId $_) -and [string]$_ -notin $known.Word[$path] })) { [pscustomobject]@{ Path = $path; Value = $item; Name = "$path=$item" } }
            }
            elseif ($known.Path.Contains($path)) { continue }
            # One setting per path that a plan and its rule set differently, so that each is read on its own.
            elseif ($path -eq 'conditions.planConflict') { foreach ($item in @($value)) { [pscustomobject]@{ Path = $path; Value = $item; Name = "$path=$item" } } }
            elseif ($known.Parent.Contains($path) -and ($value -is [System.Collections.IDictionary] -or $value -is [System.Management.Automation.PSCustomObject])) { $open.Enqueue(@($path, $value)) }
            elseif (Test-CAInvConditionSet -Value $value) { [pscustomobject]@{ Path = $path; Value = $value; Name = $path } }
        }
    }
}

function Test-CAInvObjectId {
    # Whether a user or an app in a policy is an id. Anything else is a word of Microsoft for a group of users or apps.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Value)
    [guid]::TryParse([string]$Value, [ref][guid]::Empty)
}

function Test-CAInvWeakReading {
    # Whether a setting has a reading in which it certainly protects nobody (Set-CAInvSettingReading -Weak). For the others the
    # check itself reads the setting as no proof.
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Path)
    $Path -match '\.include(Users|Applications)$|\.guestOrExternalUserTypes$|\.applicationFilter\.mode$|^grantControls\.operator$|^conditions\.planConflict$'
}

function Set-CAInvSettingReading {
    <#
    .SYNOPSIS
    Changes a copy of a policy, so that a setting that this pack does not know reads as something that it does know.
    .DESCRIPTION
    Without -Weak: the reading that asks the most, as if Microsoft added nothing. The policy is on, asks for every control, and is
    for everybody or everything that a new word can stand for. With -Weak: the reading that asks the least. A new word stands for
    nobody or nothing, a new operator asks for nothing, a new guest type that is left out stands for every guest, and an
    application filter leaves apps out.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] [object] $Policy, [Parameter(Mandatory)] [object] $Setting, [switch] $Weak)
    if (-not $PSCmdlet.ShouldProcess('a copy in memory')) { return }
    $names = @($Setting.Path -split '\.')
    $leaf = $names[-1]
    $parent = $Policy
    foreach ($name in @($names | Select-Object -SkipLast 1)) { $parent = $parent.$name }
    $guests = 'internalGuest,b2bCollaborationGuest,b2bCollaborationMember,b2bDirectConnectUser,otherExternalUser,serviceProvider'
    switch -Regex ($Setting.Path) {
        # A plan and its rule that choose other tenants: the second reading is all organizations.
        '^conditions\.planConflict$' {
            if ($Weak -and $Setting.Value -match 'GuestsOrExternalUsers\.externalTenants$') { $Policy.conditions.users.(([string]$Setting.Value).Split('.')[2]).externalTenants = $null }
            $rest = [object[]]@($parent.planConflict | Where-Object { $_ -ne $Setting.Value })
            if ($rest.Count -gt 0) { $parent.planConflict = $rest } else { $parent.PSObject.Properties.Remove($leaf) }
        }
        '^state$' { $parent.state = 'enabled' }
        '^grantControls\.operator$' {
            $parent.operator = if ($Weak) { 'OR' } else { 'AND' }
            if ($Weak) { foreach ($name in @($parent.PSObject.Properties.Name | Where-Object { $_ -ne 'operator' -and $_ -notlike '*@odata*' })) { $parent.$name = if ($parent.$name -is [array]) { , [object[]]@() } else { $null } } }
        }
        '\.include(Users|Applications)$' {
            $parent.$leaf = [string[]]@(if ($Weak) { $parent.$leaf | Where-Object { $_ -ne $Setting.Value } } else { 'All' })
        }
        '^grantControls\.builtInControls$|\.exclude(Users|Applications)$' { $parent.$leaf = [string[]]@($parent.$leaf | Where-Object { $_ -ne $Setting.Value }) }
        '\.guestOrExternalUserTypes$' {
            # Every guest: a new type that is included at its widest, and one that is left out at its widest.
            if ([bool]$Weak -eq ($Setting.Path -like '*.exclude*')) {
                $parent.$leaf = $guests
                if ($parent.PSObject.Properties['externalTenants']) { $parent.externalTenants = $null }
            }
            else {
                $parent.$leaf = @([string]$parent.$leaf -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne $Setting.Value }) -join ','
                if (-not $parent.$leaf) { $Policy.conditions.users.($names[2]) = $null }
            }
        }
        '\.applicationFilter\.mode$' { if ($Weak) { $parent.mode = 'exclude' } else { $Policy.conditions.applications.applicationFilter = $null } }
        '\.deviceFilter\.mode$' { $Policy.conditions.devices.deviceFilter = $null }
        # At most the platform and the client apps for which most controls exist.
        '\.includePlatforms$' { $parent.$leaf = @('windows') }
        '\.clientAppTypes$' { $parent.$leaf = @('mobileAppsAndDesktopClients') }
        '^sessionControls\.signInFrequency\.type$' { $parent.$leaf = 'hours' }
        '^sessionControls\.persistentBrowser\.mode$' { $parent.$leaf = 'never' }
        default { $parent.PSObject.Properties.Remove($leaf) }
    }
    # A policy that names nobody, or nothing, says None.
    if ($Weak -and $Setting.Path -match '^conditions\.users\.include') {
        $users = $Policy.conditions.users
        if (@($users.PSObject.Properties | Where-Object { $_.Name -like 'include*' -and (Test-CAInvConditionSet -Value $_.Value) }).Count -eq 0) { $users.includeUsers = @('None') }
    }
    if ($Weak -and $Setting.Path -eq 'conditions.applications.includeApplications' -and @($parent.$leaf).Count -eq 0 -and -not (Get-CAInvProperty -InputObject $parent -Path 'applicationFilter.mode' -Default '')) { $parent.$leaf = @('None') }
}

function ConvertTo-CAInvPolicyReading {
    <#
    .SYNOPSIS
    The policies as a check has to read them when one of them sets something that this pack does not know.
    .DESCRIPTION
    Read-CAInvGraph calls this for the policy list. A check reads such a setting as no proof: it narrows the policy
    (Get-CAInvPolicyNarrowing), or is another way to meet the grant (Get-CAInvPolicyControl). A session control with a part that
    is not known is left out here, because nobody can say what the control still does. A new session control next to the known
    ones only asks more, so it changes nothing.
    What was found is kept in $script:CAInvUnknownUse. Resolve-CAInvUnknownSetting then has the check read the policies again
    with settings that it knows, at the least and at the most that the new one can mean (Set-CAInvSettingReading), to see whether
    it decides the result. $script:CAInvWithoutUnknown says which setting is read how: 'policy id|name of the setting' at the
    most, the same with 'weak:' before it at the least.
    A policy that is off is left as it is.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $found = @{}
    foreach ($policy in $Policies) {
        if ($null -eq $policy -or [string](Get-CAInvProperty -InputObject $policy -Path 'state' -Default '') -eq 'disabled') { continue }
        $settings = @(Get-CAInvUnknownSetting -Policy $policy)
        if ($settings.Count -gt 0) { $found[[string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')] = $settings }
    }
    $without = $script:CAInvWithoutUnknown
    # The check may be evaluated again: keep its other reads until it is done, as a check under a target set does.
    if (-not $without) { Update-CAInvEarlyReadCache -Keep:($found.Count -gt 0) }
    # The report pages show the policies as they are.
    if ($found.Count -eq 0 -or (Get-CAInvEvaluatedCheckId) -eq 'Report-01') { return $Policies }
    if (-not $without) {
        $items = @(foreach ($policy in $Policies) { foreach ($setting in @($found[[string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')] | Where-Object { $_ })) { [pscustomobject]@{ Policy = $policy; Path = $setting.Path; Value = $setting.Value; Name = $setting.Name } } })
        $script:CAInvUnknownUse = [pscustomobject]@{ CheckId = Get-CAInvEvaluatedCheckId; Token = (Get-CAInvRunToken); Items = $items }
        Write-CAInvTrace "policy settings not known: $(@($items | ForEach-Object Path | Select-Object -Unique) -join ', ')"
        $without = @()
    }
    @(foreach ($policy in $Policies) {
            $id = [string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')
            $settings = @($found[$id] | Where-Object { $_ })
            $most = @($settings | Where-Object { "$id|$($_.Name)" -in $without })
            $least = @($settings | Where-Object { "weak:$id|$($_.Name)" -in $without })
            # sessionControls.signInFrequency.x: a part of a control. sessionControls.x: a control of its own.
            $partOf = @($settings | Where-Object { $_ -notin $most -and $_.Path -match '^sessionControls\..+\.' } | ForEach-Object { ($_.Path -split '\.')[0..1] -join '.' } | Select-Object -Unique)
            if ($most.Count + $least.Count + $partOf.Count -eq 0) { $policy; continue }
            # The policies are shared by every check in the run, so a copy is changed.
            $copy = ConvertTo-Json -InputObject $policy -Depth 30 -Compress | ConvertFrom-Json -Depth 30
            foreach ($setting in $most) { Set-CAInvSettingReading -Policy $copy -Setting $setting }
            foreach ($setting in $least) { Set-CAInvSettingReading -Policy $copy -Setting $setting -Weak }
            foreach ($path in $partOf) { $copy.sessionControls.PSObject.Properties.Remove(($path -split '\.')[-1]) }
            $copy
        })
}

function Get-CAInvEvaluatedCheckId {
    # The check that is evaluated now. Report-01 evaluates other checks under its own id (Invoke-CAInvCheckVerdict).
    [CmdletBinding()]
    [OutputType([string])]
    param()
    if ($script:CAInvCapture) { return [string]$script:CAInvCapture.CheckId }
    [string](Get-CAInvCurrentCheckId)
}

function Resolve-CAInvUnknownSetting {
    <#
    .SYNOPSIS
    What a result becomes when a policy sets something that this pack does not know. Nothing when no policy does.
    .DESCRIPTION
    The check has read such a setting as no proof. Here it is evaluated again with the least that the setting can mean, where that
    says more than the check itself does (Test-CAInvWeakReading), and with the most, as if no such setting were there. When all
    give the same result, the settings do not matter: a proven gap stays Failed. When they differ, only the setting decides, and a
    person has to say what it does: Investigate. Several settings can hide each other: the state of one policy and a condition of
    another. So when the result stays the same, each setting is also left out on its own, in every policy that has it, and with
    up to three settings in every combination. Only the settings that change the result by themselves are named.
    .OUTPUTS
    Changed (true: the result has to be Investigate), Summary, Note (label and sentence for a fact) and Fix.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # What ConvertTo-CAInvPolicyReading kept: CheckId, Token and Items (Policy, Path, Value).
        [Parameter(Mandatory)] [object] $Use,
        [Parameter(Mandatory)] [ValidateSet('Verdict', 'Investigate', 'Skipped')] [string] $Kind,
        [bool] $Passed,
        [Parameter(Mandatory)] [string] $Summary
    )
    if (-not $Use.CheckId -or $Use.CheckId -ne (Get-CAInvEvaluatedCheckId) -or -not [object]::ReferenceEquals($Use.Token, (Get-CAInvRunToken))) { return }
    # Investigate already asks for a person, who needs to know about the setting as well.
    if ($Kind -eq 'Investigate') { return [pscustomobject]@{ Changed = $false; Summary = $Summary; Note = "$(Format-CAInvSettingValue $Use.Items). Such a setting never counts as protection."; Fix = '' } }
    Write-CAInvTrace 'helper Resolve-CAInvUnknownSetting'
    $status = if ($Kind -eq 'Skipped') { 'Not assessed' } elseif ($Passed) { 'Ready' } else { 'Gap' }
    $items = @($Use.Items)
    $weak = @($items | Where-Object { Test-CAInvWeakReading -Path $_.Path })
    $other = if ($weak.Count -gt 0) { Get-CAInvStatusWithout -CheckId $Use.CheckId -Weak $weak } else { $status }
    $byWeak = $other -ne $status
    if ($byWeak) { $items = $weak } else { $other = Get-CAInvStatusWithout -CheckId $Use.CheckId -Item $items }
    $mixed = $false
    $settings = @($items | Group-Object Name)
    if ($other -eq $status -and $settings.Count -gt 1) {
        # Every combination of up to three settings; of more, each setting on its own and all but one.
        $sets = @(if ($settings.Count -le 3) { 1..([math]::Pow(2, $settings.Count) - 2) } else { 0..($settings.Count - 1) | ForEach-Object { [long]1 -shl $_; ([long]1 -shl $settings.Count) - 1 - ([long]1 -shl $_) } })
        foreach ($set in $sets) {
            $left = @(for ($n = 0; $n -lt $settings.Count; $n++) { if ([long]$set -band ([long]1 -shl $n)) { $settings[$n].Group } })
            $other = Get-CAInvStatusWithout -CheckId $Use.CheckId -Item $left -Weak @($weak | Where-Object { $_ -notin $left })
            if ($other -ne $status) { $mixed = $true; break }
        }
    }
    elseif ($other -ne $status) {
        # Name only the settings that change the result by themselves, or with more than six settings the policies.
        $parts = @($items | Group-Object { "$([string](Get-CAInvProperty -InputObject $_.Policy -Path 'id' -Default ''))|$($_.Name)" })
        if ($parts.Count -gt 6) { $parts = @($items | Group-Object { [string](Get-CAInvProperty -InputObject $_.Policy -Path 'id' -Default '') }) }
        if ($parts.Count -gt 1 -and $parts.Count -le 6) {
            $deciding = @($parts | Where-Object { $part = if ($byWeak) { @{ Weak = $_.Group } } else { @{ Item = $_.Group } }; (Get-CAInvStatusWithout -CheckId $Use.CheckId @part) -ne $status } | ForEach-Object Group)
            if ($deciding.Count -gt 0) { $items = $deciding }
        }
    }
    if ($other -eq $status) { return [pscustomobject]@{ Changed = $false; Summary = $Summary; Note = "$(Format-CAInvSettingValue $items). Such a setting never counts as protection; without it the result is the same."; Fix = '' } }
    # A conflict between a plan and its rule is not a new setting of Microsoft, and it is solved in the plan.
    $conflict = @($items | Where-Object { $_.Path -ne 'conditions.planConflict' }).Count -eq 0
    $names = @($(if ($conflict) { $items.Value | ForEach-Object { '`{0}`' -f ($_ -replace '^conditions\.') } } else { $items | ForEach-Object { '`{0}`' -f $_.Path } }) | Select-Object -Unique)
    $policies = @($items | ForEach-Object { [string](Get-CAInvProperty -InputObject $_.Policy -Path 'displayName' -Default '') } | Select-Object -Unique)
    $what = "$(@($names | Select-Object -First 2) -join ' and ')$(if ($names.Count -gt 2) { " and $($names.Count - 2) more" })"
    $where = "$(Format-CAInvFixName @($policies | Select-Object -First 2))$(if ($policies.Count -gt 2) { " and $($policies.Count - 2) more" })"
    $said = @{ Ready = 'Passed'; Gap = 'Failed'; 'Not assessed' = 'Skipped'; 'Review required' = 'Investigate' }
    # A new word for a group of users or apps always matters: the question is for whom or what it stands.
    $either = $mixed -or $byWeak -or @($items | Where-Object { $_.Path -match '\.(include|exclude)(Users|Applications)$' }).Count -gt 0
    [pscustomobject]@{
        Changed = $true
        Summary = "This result depends on $(if ($names.Count -eq 1) { 'a setting' } else { 'settings' }) that $(if ($conflict) { 'the plan and the rule set differently' } else { 'this pack does not know' }): $what in $where. It is $(if ($either) { "$($said[$status]) or $($said[$other]), depending on what $(if ($names.Count -eq 1) { 'the setting does' } else { 'the settings do' })" } else { "$($said[$status]) when the setting matters for this check, and $($said[$other]) when it does not" })."
        Note = "$(Format-CAInvSettingValue $items). Such a setting never counts as protection."
        Fix = if ($conflict) {
            Format-CAInvFix -Goal "set $what in one place for $where." -Steps @(
                "Go to **Entra ID** > **Conditional Access** > **Policy plans (Preview)** and open the plan of $where."
                "Set $what in the plan or in the rule, not in both."
                'Run the test again.'
            )
        }
        else { Format-CAInvFix -Goal "find out what $what does in $where." -Steps @(
            "Go to **Entra ID** > **Conditional Access** > **Policies**, open $where and look for a new option. Microsoft Learn describes new options under **What's new in Microsoft Entra**."
            if ($either) { "Decide what it means for this check: the result is $($said[$status]) or $($said[$other])." }
            else {
                "The setting changes for whom, for which apps or when the policy applies, or gives a weaker way in: the result is $($said[$status]).$(if ($status -eq 'Gap') { ' Turn the setting off, or add a policy without it.' })"
                "It changes none of that: the result is $($said[$other])."
            }
            'The result stays Investigate until this pack knows the setting. Report the name of the setting at https://github.com/0125joel/CAInventory/issues.'
        ) }
    }
}

function Get-CAInvStatusWithout {
    # The status of a check when these settings (Policy, Name) are read at the most (-Item) or at the least (-Weak) that they can
    # mean (ConvertTo-CAInvPolicyReading). The check itself reads the others.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $CheckId, [AllowEmptyCollection()] [object[]] $Item = @(), [AllowEmptyCollection()] [object[]] $Weak = @())
    $kept = $script:CAInvPolicyUse
    $script:CAInvWithoutUnknown = [string[]]@(
        $Item | ForEach-Object { "$([string](Get-CAInvProperty -InputObject $_.Policy -Path 'id' -Default ''))|$($_.Name)" }
        $Weak | ForEach-Object { "weak:$([string](Get-CAInvProperty -InputObject $_.Policy -Path 'id' -Default ''))|$($_.Name)" }
    )
    try {
        $verdict = Invoke-CAInvCheckVerdict -CheckId $CheckId -NoReuse
        # Every check that reads the policy list has to be in Invoke-CAInvRolloutCheck. Without it nothing was compared.
        if ($verdict.Summary -like 'No native test function*') { throw $verdict.Summary }
        [string]$verdict.Status
    }
    finally {
        $script:CAInvWithoutUnknown = $null
        $script:CAInvPolicyUse = $kept
    }
}

function Format-CAInvSettingValue {
    # 'P sets x to y' for up to five settings, for a fact.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object[]] $Item)
    @($Item | Select-Object -First 5 | ForEach-Object {
            if ($_.Path -eq 'conditions.planConflict') {
                return "the plan and the rule of $(Format-CAInvFixName ([string](Get-CAInvProperty -InputObject $_.Policy -Path 'displayName' -Default ''))) set ``$($_.Value -replace '^conditions\.')`` differently"
            }
            $text = if ($_.Value -is [string]) { $_.Value } else { ConvertTo-Json -InputObject $_.Value -Depth 9 -Compress }
            if ($text.Length -gt 120) { $text = $text.Substring(0, 120) + '...' }
            "$(Format-CAInvFixName ([string](Get-CAInvProperty -InputObject $_.Policy -Path 'displayName' -Default ''))) sets ``$($_.Path)`` to ``$($text.Replace('`', "'"))``"
        }) -join '; '
}
