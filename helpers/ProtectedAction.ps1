function Get-CAInvStrongerStrength {
    <#
    .SYNOPSIS
    The ids of the authentication strengths that are passwordless or phishing-resistant.
    .DESCRIPTION
    The built-in Passwordless MFA and Phishing-resistant MFA strengths, plus each custom strength whose combinations are
    all in one of these two. The strengths are read only when one of -Policies uses a custom strength.
    .OUTPUTS
    Ids and Error (text, or '' when the strengths were read or are not needed).
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [AllowNull()] [object[]] $Policies)
    Write-CAInvTrace 'helper Get-CAInvStrongerStrength'
    $builtIn = @('00000000-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000004')
    $used = @($Policies | ForEach-Object { [string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '') } |
            Where-Object { $_ -and $_ -notlike '00000000-0000-0000-0000-00000000000*' })
    if ($used.Count -eq 0) { return [pscustomobject]@{ Ids = $builtIn; Error = '' } }
    try { $strengths = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationStrength/policies' -ApiVersion v1.0) }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        return [pscustomobject]@{ Ids = $builtIn; Error = [string]$_.Exception.Message }
    }
    $allowed = @($strengths | Where-Object { [string]$_.id -in $builtIn } | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'allowedCombinations' -Default @() })
    $custom = @(foreach ($strength in $strengths) {
            $combinations = @(Get-CAInvProperty -InputObject $strength -Path 'allowedCombinations' -Default @() | Where-Object { $_ })
            if ($combinations.Count -gt 0 -and @($combinations | Where-Object { $_ -notin $allowed }).Count -eq 0) { [string]$strength.id }
        })
    [pscustomobject]@{ Ids = @($builtIn + $custom | Sort-Object -Unique); Error = '' }
}

function Get-CAInvContextPolicy {
    <#
    .SYNOPSIS
    The policies for one authentication context, by whether they ask for more than MFA.
    .DESCRIPTION
    More than MFA is a passwordless or phishing-resistant strength, a sign-in frequency, a managed device or a block.
    A device filter narrows a policy, except for a managed device or a block, where the filter decides which devices
    the policy reaches.
    .OUTPUTS
    Enabled and Inactive (report-only or off) policies for the context, and of the enabled ones: Proven, Judge (a
    managed device or block whose device filter a person must judge), Unread (a custom strength that could not be
    read) and Narrowed (asks for more, but not at every sign-in).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Context,
        [AllowEmptyCollection()] [AllowNull()] [object[]] $Policies,
        [Parameter(Mandatory)] [object] $Strength
    )
    Write-CAInvTrace 'helper Get-CAInvContextPolicy'
    $using = @($Policies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @()) -contains $Context })
    $enabled = @($using | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
    $sorted = @{ Proven = @(); Judge = @(); Unread = @(); Narrowed = @() }
    foreach ($policy in $enabled) {
        $strong = Test-CAInvPolicyRequiresMfa -Policy $policy -PhishingResistant -StrengthIds $Strength.Ids
        $frequency = $null -ne (Get-CAInvSignInFrequencyHour -Policy $policy)
        $reach = if (Test-CAInvPolicyKeepsUnmanagedOut -Policy $policy) { (Get-CAInvUnmanagedDeviceReach -Policy $policy).Reach } else { 'None' }
        $strengthId = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
        $unread = [bool]$Strength.Error -and $strengthId -and (Test-CAInvPolicyRequiresMfa -Policy $policy -PhishingResistant -StrengthIds $strengthId) -and
            $strengthId -notlike '00000000-0000-0000-0000-00000000000*'
        $whole = @(Get-CAInvPolicyNarrowing -Policy $policy).Count -eq 0
        $deviceWhole = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow DeviceFilter).Count -eq 0
        $bucket = if (($whole -and ($strong -or $frequency)) -or ($deviceWhole -and $reach -eq 'All')) { 'Proven' }
            elseif ($deviceWhole -and $reach -in 'Part', 'Unknown') { 'Judge' }
            elseif ($whole -and $unread) { 'Unread' }
            elseif ($strong -or $frequency -or $reach -ne 'None') { 'Narrowed' }
        if ($bucket) { $sorted[$bucket] += $policy }
    }
    [pscustomobject]@{
        Enabled  = $enabled
        Inactive = @($using | Where-Object { -not (Test-CAInvPolicyEnabled -Policy $_) })
        Proven   = $sorted.Proven
        Judge    = $sorted.Judge
        Unread   = $sorted.Unread
        Narrowed = $sorted.Narrowed
    }
}

function Get-CAInvProtectedActionHolder {
    <#
    .SYNOPSIS
    The enabled users that hold a role which can change Conditional Access policies (-Group policy) or the authentication
    context of a protected action (-Group context), on any scope. Custom roles count.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('policy', 'context')] [string] $Group,
        [Parameter(Mandatory)] [object] $Catalog
    )
    Write-CAInvTrace 'helper Get-CAInvProtectedActionHolder'
    $map = [ordered]@{}
    foreach ($role in @($Catalog.Roles.Values | Where-Object IsEnabled | Sort-Object Name)) {
        $hits = @(if ($Group -eq 'context') { $role.Actions | Where-Object { $_ -eq 'microsoft.directory/resourceNamespaces/resourceActions/authenticationContext/update' } }
            else { $role.Actions | Where-Object { $_ -like 'microsoft.directory/conditionalAccessPolicies/*' -and $_ -notlike '*/read' } })
        if ($hits.Count -gt 0) { $map[$role.Id] = $role.Name }
    }
    Get-CAInvScopedRoleHolder -RoleMap $map
}

function Get-CAInvContextCoverage {
    <#
    .SYNOPSIS
    Whether the policies of an authentication context that ask for more than MFA cover all of -Holders.
    .DESCRIPTION
    Coverage is measured with every policy that may count, then with the proven ones only. A gap with all of them is
    proven. Passed needs the proven ones; a policy with an unread strength gives Skipped, a policy to judge Investigate.
    .OUTPUTS
    Verdict (Passed, Failed, Skipped or Investigate) and Coverage (of Get-CAInvUserCoverage).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [object] $Holders,
        [AllowEmptyCollection()] [AllowNull()] [string[]] $IgnoreRoleId = @()
    )
    Write-CAInvTrace 'helper Get-CAInvContextCoverage'
    $measure = @{ Users = $Holders.Users; Roles = $Holders.Roles; Narrowed = $Policy.Narrowed; IgnoreRoleId = $IgnoreRoleId }
    $any = @($Policy.Proven) + @($Policy.Judge) + @($Policy.Unread)
    $coverage = Get-CAInvUserCoverage -Policies $any @measure
    if ($coverage.Verdict -eq 'Failed') { return [pscustomobject]@{ Verdict = 'Failed'; Coverage = $coverage } }
    $proven = if (@($Policy.Proven).Count -eq $any.Count) { $coverage } else { Get-CAInvUserCoverage -Policies $Policy.Proven @measure }
    $verdict = if ($proven.Verdict -eq 'Passed') { 'Passed' }
        elseif (@($Policy.Unread).Count -eq 0 -and @($Policy.Judge).Count -gt 0 -and $coverage.Verdict -eq 'Passed') { 'Investigate' }
        else { 'Skipped' }
    [pscustomobject]@{ Verdict = $verdict; Coverage = $(if ($verdict -eq 'Skipped') { $coverage } else { $proven }) }
}
