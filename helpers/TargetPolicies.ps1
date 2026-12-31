function Get-CAInvTargetPolicySetting {
    <#
    .SYNOPSIS
    Reads CAInventory.TargetPolicyInclude and CAInventory.TargetPolicyExclude as two clean string arrays.
    .DESCRIPTION
    Each entry is a policy id or a display name, where a display name may use * as a wildcard (NEW-*). An entry
    that is not a string, or is empty, throws: a typo in the target set must not silently widen it.
    #>
    [CmdletBinding()]
    param()
    $lists = @{}
    foreach ($name in 'Include', 'Exclude') {
        $setting = "CAInventory.TargetPolicy$name"
        $raw = Get-MtSetting -Name $setting -Default @()
        # A setting left as an empty text is not set. An empty entry inside a list still throws.
        if ($raw -is [string] -and [string]::IsNullOrWhiteSpace($raw)) { $raw = @() }
        $entries = [System.Collections.Generic.List[string]]::new()
        foreach ($entry in @($raw)) {
            if ($null -eq $entry) { continue }
            if ($entry -isnot [string] -or [string]::IsNullOrWhiteSpace($entry)) {
                throw "$setting must be a list of policy ids or display names (strings, * allowed as a wildcard)."
            }
            $entries.Add($entry.Trim())
        }
        $lists[$name] = [string[]]@($entries | Select-Object -Unique)
    }
    [pscustomobject]@{ Include = $lists.Include; Exclude = $lists.Exclude }
}

function Test-CAInvTargetPolicyMatch {
    <#
    .SYNOPSIS
    True when -Entry names the policy: its id (exact, case-insensitive) or its display name (* wildcard allowed).
    .DESCRIPTION
    A display name is compared exactly first, so a name with [brackets] still matches itself; -like would read
    those as a character range. An entry that is not a valid wildcard pattern only matches exactly.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $Entry
    )
    $id = [string](Get-CAInvProperty -InputObject $Policy -Path 'id' -Default '')
    if ($id -and [string]::Equals($id, $Entry, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    $name = [string](Get-CAInvProperty -InputObject $Policy -Path 'displayName' -Default '')
    if (-not $name) { return $false }
    if ([string]::Equals($name, $Entry, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    # Only * is a wildcard, as documented: ? and [ ] in a policy name are literal characters.
    $pattern = [System.Management.Automation.WildcardPattern]::Escape($Entry).Replace('`*', '*')
    try { return [System.Management.Automation.WildcardPattern]::new($pattern, [System.Management.Automation.WildcardOptions]::IgnoreCase).IsMatch($name) }
    catch { return $false }
}

function Resolve-CAInvTargetPolicySet {
    <#
    .SYNOPSIS
    Resolves the target policy set (CAInventory.TargetPolicyInclude/Exclude) against the tenant's policy list.
    .DESCRIPTION
    Exclude wins over Include. An empty Include with a non-empty Exclude means "every policy except these". With a
    configured set, only the policies in scope exist for the checks, and their ids are in IncludedIds: a
    report-only policy among them counts as On.
    Without either setting the set is not configured and every policy is in scope, which is the behaviour of
    earlier versions. Entries that match no policy are returned in Unmatched, so the pages can name them instead
    of ignoring them. -Include and -Exclude override the settings (used by the tests of this helper).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [string[]] $Include,
        [string[]] $Exclude
    )
    Write-CAInvTrace 'helper Resolve-CAInvTargetPolicySet'
    if (-not $PSBoundParameters.ContainsKey('Include') -or -not $PSBoundParameters.ContainsKey('Exclude')) {
        $setting = Get-CAInvTargetPolicySetting
        if (-not $PSBoundParameters.ContainsKey('Include')) { $Include = $setting.Include }
        if (-not $PSBoundParameters.ContainsKey('Exclude')) { $Exclude = $setting.Exclude }
    }
    $Include = [string[]]@($Include | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $Exclude = [string[]]@($Exclude | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $all = @($Policies | Where-Object { $null -ne $_ })
    $configured = ($Include.Count + $Exclude.Count) -gt 0

    $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $inScope = [System.Collections.Generic.List[object]]::new()
    $excluded = [System.Collections.Generic.List[object]]::new()
    $includedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $excludedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $leftOut = 0
    foreach ($policy in $all) {
        $isExcluded = $false
        foreach ($entry in $Exclude) {
            if (Test-CAInvTargetPolicyMatch -Policy $policy -Entry $entry) { $isExcluded = $true; [void]$used.Add("x|$entry") }
        }
        $isIncluded = $Include.Count -eq 0
        foreach ($entry in $Include) {
            if (Test-CAInvTargetPolicyMatch -Policy $policy -Entry $entry) { $isIncluded = $true; [void]$used.Add("i|$entry") }
        }
        $id = [string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')
        if ($isExcluded) {
            $excluded.Add($policy)
            $leftOut++
            if ($id) { [void]$excludedIds.Add($id) }
        }
        elseif ($isIncluded) {
            $inScope.Add($policy)
            if ($id -and $configured) { [void]$includedIds.Add($id) }
        }
        else { $leftOut++ }
    }
    $unmatched = [string[]]@(
        @($Include | Where-Object { -not $used.Contains("i|$_") })
        @($Exclude | Where-Object { -not $used.Contains("x|$_") })
    )
    [pscustomobject]@{
        Configured  = $configured
        Include     = $Include
        Exclude     = $Exclude
        Unmatched   = $unmatched
        Policies    = $(if ($configured) { $inScope.ToArray() } else { $all })
        Excluded    = $excluded.ToArray()
        IncludedIds = $includedIds
        ExcludedIds = $excludedIds
        LeftOut     = $leftOut
    }
}

function Enable-CAInvPolicyView {
    <#
    .SYNOPSIS
    Makes Read-CAInvGraph return the CA policy list as the target set describes it (see ConvertTo-CAInvPolicyView).
    .DESCRIPTION
    MP.CA.Inv.Report-01 turns this view on around the evaluation of the wave checks and always turns it off again
    in a finally block (Disable-CAInvPolicyView). Every other check gets its view from Get-CAInvActivePolicyView.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $TargetSet)
    Write-CAInvTrace 'helper Enable-CAInvPolicyView'
    $script:CAInvPolicyView = [pscustomobject]@{ Set = $TargetSet; Promote = $true }
}

function Disable-CAInvPolicyView {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Disable-CAInvPolicyView'
    $script:CAInvPolicyView = $null
}

function Clear-CAInvOwnedReadCache {
    <#
    .SYNOPSIS
    Drops the read cache a check made for its two evaluations.
    .DESCRIPTION
    Complete-CAInvTest calls this with -Force. A check that was aborted (a timeout) never gets there, so every read
    calls it too: a cache of another check or another run is dropped before it can serve old data.
    #>
    [CmdletBinding()]
    param([switch] $Force)
    # The check is done, so when the same check runs again it starts as a new one (Open-CAInvEarlyReadCache).
    if ($Force -and $script:CAInvPolicyListSeen) { $script:CAInvPolicyListSeen.CheckId = '' }
    $owned = $script:CAInvOwnedReadCache
    if (-not $owned) { return }
    if (-not $Force -and $owned.CheckId -eq [string](Get-CAInvCurrentCheckId) -and [object]::ReferenceEquals($owned.Token, (Get-CAInvRunToken))) { return }
    if ([object]::ReferenceEquals($script:CAInvReadCache, $owned.Cache)) { $script:CAInvReadCache = $null }
    $script:CAInvOwnedReadCache = $null
}

function Open-CAInvEarlyReadCache {
    <#
    .SYNOPSIS
    Keeps what a check reads before the policy list, for when the check has to be evaluated a second time.
    .DESCRIPTION
    Only the policy list shows whether that is needed (a setting that this pack does not know, or a target set). A read that is
    done again could fail, and that failure would then look like the effect of the setting. Once a check of this run saw that no
    policy has such a setting, nothing is kept.
    #>
    [CmdletBinding()]
    param()
    if ($null -ne $script:CAInvReadCache) { return }
    $checkId = [string](Get-CAInvCurrentCheckId)
    if (-not $checkId) { return }
    $token = Get-CAInvRunToken
    $seen = $script:CAInvPolicyListSeen
    if ($seen -and [object]::ReferenceEquals($seen.Token, $token) -and (-not $seen.Again -or $seen.CheckId -eq $checkId)) { return }
    $script:CAInvReadCache = @{}
    $script:CAInvOwnedReadCache = @{ CheckId = $checkId; Token = $token; Cache = $script:CAInvReadCache; Early = $true }
}

function Update-CAInvEarlyReadCache {
    # The policy list was read: keep the other reads of this check for a second evaluation, or drop them.
    [CmdletBinding()]
    param([switch] $Keep)
    $checkId = [string](Get-CAInvCurrentCheckId)
    if (-not $checkId) { return }
    # A wrong entry stops the checks that use the target set (Get-CAInvActivePolicyView), and only those.
    $targetSet = try { $setting = Get-CAInvTargetPolicySetting; ($setting.Include.Count + $setting.Exclude.Count) -gt 0 } catch { $false }
    $script:CAInvPolicyListSeen = @{ CheckId = $checkId; Token = (Get-CAInvRunToken); Again = $Keep -or $targetSet }
    $owned = $script:CAInvOwnedReadCache
    if ($Keep) {
        if ($owned) { $owned.Early = $false }
        if ($null -eq $script:CAInvReadCache) {
            $script:CAInvReadCache = @{}
            $script:CAInvOwnedReadCache = @{ CheckId = $checkId; Token = (Get-CAInvRunToken); Cache = $script:CAInvReadCache }
        }
    }
    elseif ($owned -and $owned.Early) { Clear-CAInvOwnedReadCache -Force }
}

function Get-CAInvActivePolicyView {
    <#
    .SYNOPSIS
    Returns the policy view that applies to this read, or $null when the policy list must stay as it is.
    .DESCRIPTION
    With CAInventory.TargetPolicyInclude or CAInventory.TargetPolicyExclude set, every MP.CA.Inv check sees only the
    policies in that set, and report-only policies in it count as On. Exceptions: Foundation-11 (the tenant limit
    counts every policy) and Evidence-02 (sign-in evidence of what really happened) see the tenant as it is,
    Foundation-06 (policy status) sees the set with the real states, and Report-01 turns its own view on.
    Complete-CAInvTest sets $script:CAInvRealState to evaluate a passed check again with the real states.
    What was applied is kept in $script:CAInvPolicyUse, so Complete-CAInvTest can say so in the result.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $checkId = [string](Get-CAInvCurrentCheckId)
    $view = $script:CAInvPolicyView
    if (-not $view) {
        if (-not $checkId -or $checkId -in @('Report-01', 'Foundation-11', 'Evidence-02')) { return $null }
        $setting = Get-CAInvTargetPolicySetting
        if (($setting.Include.Count + $setting.Exclude.Count) -eq 0) { return $null }
        $set = Resolve-CAInvTargetPolicySet -Policies $Policies -Include $setting.Include -Exclude $setting.Exclude
        $view = [pscustomobject]@{ Set = $set; Promote = ($checkId -ne 'Foundation-06') }
        # A passed check is evaluated twice; cache its other reads so the second pass does not repeat them.
        if ($null -eq $script:CAInvReadCache) {
            $script:CAInvReadCache = @{}
            $script:CAInvOwnedReadCache = @{ CheckId = $checkId; Token = (Get-CAInvRunToken); Cache = $script:CAInvReadCache }
        }
        elseif ($script:CAInvOwnedReadCache) { $script:CAInvOwnedReadCache.Early = $false }
    }
    $script:CAInvPolicyUse = [pscustomobject]@{ CheckId = $checkId; Token = (Get-CAInvRunToken); Set = $view.Set; Promote = $view.Promote }
    if ($script:CAInvRealState) { return [pscustomobject]@{ Set = $view.Set; Promote = $false } }
    $view
}

function ConvertTo-CAInvPolicyView {
    <#
    .SYNOPSIS
    Returns the policy list as seen under a policy view, or the list unchanged without one.
    .DESCRIPTION
    Only the policies in the target set are returned. With Promote, a report-only policy in the set is returned as
    if it were On and marked with caiInvPromoted. A policy that is Off stays Off.
    The cached policy objects are shared by every check in the run, so they are never changed: a promoted policy is
    returned as a shallow copy.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyCollection()] [object[]] $Policies,
        [AllowNull()] [object] $View = $script:CAInvPolicyView
    )
    if ($null -eq $View -or -not $View.Set.Configured) { return $Policies }
    @(foreach ($policy in $Policies) {
            if ($null -eq $policy) { continue }
            $id = [string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')
            if (-not $View.Set.IncludedIds.Contains($id)) { continue }
            $state = [string](Get-CAInvProperty -InputObject $policy -Path 'state' -Default '')
            if ($View.Promote -and $state -eq 'enabledForReportingButNotEnforced') {
                $copy = [ordered]@{}
                if ($policy -is [System.Collections.IDictionary]) { foreach ($key in $policy.Keys) { $copy[$key] = $policy[$key] } }
                else { foreach ($property in $policy.PSObject.Properties) { $copy[$property.Name] = $property.Value } }
                $copy['state'] = 'enabled'
                $copy['caiInvPromoted'] = $true
                [pscustomobject]$copy
            }
            else { $policy }
        })
}

function Resolve-CAInvTargetSetOutcome {
    <#
    .SYNOPSIS
    Adjusts the verdict of a check that read the policy list under a target set.
    .DESCRIPTION
    The set is judged on its design: a report-only policy counts as On, and MP.CA.Inv.Foundation-06 fails while a
    policy in the set is not On. A pass that the policies that are On do not carry yet says so in its first line,
    with the policies to switch on. Nothing in the set, or only policies that are Off: there is no design to judge,
    so Investigate (Foundation-06: Failed), never a pass. Checks that do not depend on the policy state keep their
    verdict. Every result says it was measured against the set.
    -NoRealState skips the second evaluation (used by the waves, which count report-only policies as On).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [object] $Use,
        [Parameter(Mandatory)] [ValidateSet('Verdict', 'Investigate', 'Skipped')] [string] $Kind,
        [bool] $Passed,
        [Parameter(Mandatory)] [string] $Summary,
        [AllowNull()] [object[]] $AffectedObjects,
        [switch] $NoRealState
    )
    Write-CAInvTrace 'helper Resolve-CAInvTargetSetOutcome'
    $set = $Use.Set
    $outcome = [pscustomobject]@{ Kind = $Kind; Passed = $Passed; Summary = $Summary; Note = '' }
    $inScope = @($set.Policies | Where-Object { $null -ne $_ })
    # Condition-12 judges the Global Secure Access setting; it reads the policies only to list who uses it.
    # Condition-18, -19 and -20 judge the MFA service settings; Condition-18 reads the policies only to name a clash.
    # Identity-07 judges all dynamic groups, whatever the policies are; the policies only add a last-result read for the groups they use.
    $restsOnPolicies = $Use.CheckId -notin @('Condition-12', 'Condition-18', 'Condition-19', 'Condition-20', 'Identity-07')
    # An Investigate stays: it can be an error in the check itself, which an empty set must not hide.
    if ($inScope.Count -eq 0 -and $restsOnPolicies -and $Kind -ne 'Investigate') {
        # A check that already gave no verdict (an inventory, or a missing license) stays Skipped.
        $outcome.Kind = if ($Use.CheckId -eq 'Foundation-06') { 'Verdict' } elseif ($Kind -eq 'Skipped') { 'Skipped' } else { 'Investigate' }
        $outcome.Passed = $false
        $outcome.Summary = 'No policy matched your target set, so there is nothing to judge. Check CAInventory.TargetPolicyInclude and CAInventory.TargetPolicyExclude.'
        return $outcome
    }
    $reportOnly = @($inScope | Where-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'state' -Default '') -eq 'enabledForReportingButNotEnforced' })
    $note = 'Measured against your target set (CAInventory.TargetPolicyInclude and CAInventory.TargetPolicyExclude), not the whole tenant.'
    if ($Use.Promote -and $reportOnly.Count -gt 0) {
        $note += " $(Format-CAInvCount -Count $reportOnly.Count -Singular 'report-only policy in the set counts' -Plural 'report-only policies in the set count') as On for the design judgement; they do not enforce yet."
    }
    if (@($set.Unmatched).Count -gt 0) { $note += " These entries matched no policy: $(@($set.Unmatched) -join ', ')." }
    $outcome.Note = $note

    if (-not $Use.Promote -or -not $restsOnPolicies -or $Kind -ne 'Verdict' -or -not $Passed) { return $outcome }
    # These judge a policy the same whether it is On or report-only, so there is nothing to switch on.
    if ($Use.CheckId -in @('Foundation-01', 'Foundation-05', 'Foundation-14', 'Foundation-15', 'Condition-08', 'Govern-01', 'Device-09', 'Device-11')) { return $outcome }

    # A state that this pack does not know is no proof that a policy is on, and no proof that it is off either. The second
    # evaluation of Resolve-CAInvUnknownSetting reads it as on.
    $states = @($inScope | ForEach-Object {
            $state = [string](Get-CAInvProperty -InputObject $_ -Path 'state' -Default '')
            if ("$([string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default ''))|state=$state" -in $script:CAInvWithoutUnknown) { 'enabled' } else { $state }
        })
    $anyOn = $states -contains 'enabled'
    $stateNotKnown = @($states | Where-Object { $_ -notin 'enabled', 'disabled', 'enabledForReportingButNotEnforced' }).Count -gt 0
    # Identity-11 can pass on a setting outside Conditional Access, so only its second run can tell.
    $settingCanPass = $Use.CheckId -eq 'Identity-11'
    if ($reportOnly.Count -eq 0) {
        if ($anyOn -or $settingCanPass) { return $outcome }
        $outcome.Kind = 'Investigate'
        $outcome.Passed = $false
        $outcome.Summary = "$(if ($stateNotKnown) { 'No policy in your target set is known to be On or in report-only' } else { 'Every policy in your target set is Off' }), so there is no design to judge. Set the policies to report-only or On first."
        return $outcome
    }
    if ($NoRealState) { return $outcome }
    # Also with nothing On: a check that passes on an absence (Condition-05, Condition-06, Device-04) passes on the
    # real states too, and then there is nothing to switch on.
    $script:CAInvRealState = $true
    try { $real = Invoke-CAInvCheckVerdict -CheckId $Use.CheckId -NoReuse }
    finally { $script:CAInvRealState = $false }
    if ($real.Status -eq 'Ready') { return $outcome }

    # Name the policies this result rests on; without them, every report-only policy of the set.
    $reportOnlyIds = @($reportOnly | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default '') })
    $cited = @($AffectedObjects | Where-Object { $_ -and [string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default '') -in $reportOnlyIds })
    $named = if ($cited.Count -gt 0) { $cited } else { $reportOnly }
    $names = @($named | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'displayName' -Default '') } | Sort-Object -Unique)
    $list = (@($names | Select-Object -First 5) -join ', ') + $(if ($names.Count -gt 5) { " and $($names.Count - 5) more; ``MP.CA.Inv.Foundation-06`` lists them all" })
    $advice = if ($Use.CheckId -eq 'Foundation-10') { 'Microsoft can switch its managed policies on by itself, so decide to switch each one On, leave it in report-only or set it Off.' }
    else { "Switch $(if ($names.Count -eq 1) { 'it' } else { 'them' }) to On to enforce this." }
    # A paragraph of its own, so the conclusion stays one or two sentences.
    $still = "`n`n**Still in report-only:** $list. $advice"
    # A second run that ended in a verdict other than Passed proves that the policies that are On do not carry it, unless it
    # rests on something that nobody could read (Undecided).
    # With nothing On, no state that is not known and no setting outside Conditional Access, nothing can carry it.
    $notEnforced = (-not $anyOn -and -not $stateNotKnown -and -not $settingCanPass) -or $real.Status -eq 'Gap' -or ($real.Status -eq 'Review required' -and -not (Get-CAInvProperty -InputObject $real -Path 'Undecided' -Default $false))
    $outcome.Summary = if ($notEnforced) { "By design, not enforced yet: $Summary$still" }
    else { "By design: $Summary Whether the policies that are On already enforce it could not be confirmed: $(if (Get-CAInvProperty -InputObject $real -Path 'Undecided' -Default $false) { $real.Summary -replace ' It is (Passed|Failed|Skipped|Investigate) .*$' } else { $real.Summary })$still" }
    $outcome
}

function Get-CAInvTargetSetDescription {
    <#
    .SYNOPSIS
    The line the Rollout waves page shows about the policies it counted, and the unmatched entries.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()] [object] $TargetSet)
    if ($null -eq $TargetSet -or -not $TargetSet.Configured) {
        return [pscustomobject]@{
            Text      = 'Current state (no target set): only policies that are On count. Set CAInventory.TargetPolicyInclude or CAInventory.TargetPolicyExclude to measure a replacement set.'
            Unmatched = [string[]]@()
        }
    }
    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add('Include ' + $(if ($TargetSet.Include.Count) { $TargetSet.Include -join ', ' } else { 'all policies' }))
    if ($TargetSet.Exclude.Count) { $parts.Add('Exclude ' + ($TargetSet.Exclude -join ', ')) }
    $counted = @($TargetSet.Policies | Where-Object {
            [string](Get-CAInvProperty -InputObject $_ -Path 'state' -Default '') -eq 'enabledForReportingButNotEnforced' -and
            $TargetSet.IncludedIds.Contains([string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default ''))
        }).Count
    $text = 'Target set: ' + ($parts -join '; ') + '. ' +
        (Format-CAInvCount -Count $counted -Singular 'included report-only policy counts' -Plural 'included report-only policies count') + ' as On (an included Off policy stays Off); ' +
        (Format-CAInvCount -Count $TargetSet.LeftOut -Singular 'policy is' -Plural 'policies are') + ' left out, also when On. ' +
        'Sign-in history in the checks still reflects the real state.'
    [pscustomobject]@{ Text = $text; Unmatched = [string[]]@($TargetSet.Unmatched) }
}
