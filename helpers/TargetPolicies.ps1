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
    Exclude wins over Include. An empty Include with a non-empty Exclude means "every policy except these".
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
            if ($id) { [void]$excludedIds.Add($id) }
        }
        elseif ($isIncluded) {
            $inScope.Add($policy)
            # Only an explicit Include turns report-only into On for the waves; "everything except" does not.
            if ($id -and $Include.Count -gt 0) { [void]$includedIds.Add($id) }
        }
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
    }
}

function Enable-CAInvPolicyView {
    <#
    .SYNOPSIS
    Makes Read-CAInvGraph return the CA policy list as the target set describes it (see ConvertTo-CAInvPolicyView).
    .DESCRIPTION
    Only MP.CA.Inv.Report-01 turns the view on, around the evaluation of the wave checks, and always turns it off
    again in a finally block (Disable-CAInvPolicyView). The regular checks never run under it: their own rows
    measure the tenant as it is (decided for 0.3.0).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $TargetSet)
    $script:CAInvPolicyView = [pscustomobject]@{ IncludedIds = $TargetSet.IncludedIds; ExcludedIds = $TargetSet.ExcludedIds }
}

function Disable-CAInvPolicyView {
    [CmdletBinding()]
    param()
    $script:CAInvPolicyView = $null
}

function ConvertTo-CAInvPolicyView {
    <#
    .SYNOPSIS
    Returns the policy list as seen under the active policy view, or the list unchanged when no view is active.
    .DESCRIPTION
    Excluded policies are left out, also when they are On. An included report-only policy is returned as if it
    were On. An included policy that is Off stays Off, and every other policy keeps its real state.
    The cached policy objects are shared by every check in the run, so they are never changed: an included
    report-only policy is returned as a shallow copy with only its state replaced.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Policies)
    $view = $script:CAInvPolicyView
    if ($null -eq $view) { return $Policies }
    @(foreach ($policy in $Policies) {
            if ($null -eq $policy) { continue }
            $id = [string](Get-CAInvProperty -InputObject $policy -Path 'id' -Default '')
            if ($id -and $view.ExcludedIds.Contains($id)) { continue }
            $state = [string](Get-CAInvProperty -InputObject $policy -Path 'state' -Default '')
            if ($id -and $state -eq 'enabledForReportingButNotEnforced' -and $view.IncludedIds.Contains($id)) {
                $copy = [ordered]@{}
                if ($policy -is [System.Collections.IDictionary]) { foreach ($key in $policy.Keys) { $copy[$key] = $policy[$key] } }
                else { foreach ($property in $policy.PSObject.Properties) { $copy[$property.Name] = $property.Value } }
                $copy['state'] = 'enabled'
                [pscustomobject]$copy
            }
            else { $policy }
        })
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
        (Format-CAInvCount -Count @($TargetSet.Excluded).Count -Singular 'policy is' -Plural 'policies are') + ' left out, also when On. ' +
        'Sign-in history in the checks still reflects the real state.'
    [pscustomobject]@{ Text = $text; Unmatched = [string[]]@($TargetSet.Unmatched) }
}
