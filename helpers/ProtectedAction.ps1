function Get-CAInvStrongerStrength {
    <#
    .SYNOPSIS
    The ids of the authentication strengths that are passwordless or phishing-resistant.
    .DESCRIPTION
    The built-in Passwordless MFA and Phishing-resistant MFA strengths, plus each custom strength whose combinations are
    all in one of these two. The strengths are read only when one of -Policies uses a custom strength. A list without
    the two built-in strengths, or without the combinations of a used custom strength, is a failed read.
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
    $listed = @{}
    foreach ($strength in $strengths) { if ($strength) { $listed[[string]$strength.id] = @(Get-CAInvProperty -InputObject $strength -Path 'allowedCombinations' -Default @() | Where-Object { $_ }).Count } }
    if (@($builtIn | Where-Object { -not $listed[$_] }).Count -gt 0 -or @($used | Where-Object { -not $listed[$_] }).Count -gt 0) {
        return [pscustomobject]@{ Ids = $builtIn; Error = 'Microsoft Graph did not return the combinations of every strength that is needed' }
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
    The policies for one authentication context, by whether they ask for extra verification.
    .DESCRIPTION
    Extra verification is a passwordless or phishing-resistant strength, a sign-in frequency of every time or shorter
    than the 90 days Microsoft Entra ID uses by default, a managed device or a block. A device filter narrows a policy,
    except for a managed device or a block, where the filter decides which devices the policy reaches. Policies limited
    to device platforms count together when no platform is left out.
    .OUTPUTS
    Enabled and Inactive (report-only or off) policies for the context, and of the enabled ones: Proven, Judge (a
    managed device or block whose device filter a person must judge), Unread (a custom strength that could not be
    read) and Narrowed (asks for extra verification, but not at every sign-in).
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
        # 2160 hours is the rolling window of 90 days that Microsoft Entra ID uses without a policy.
        $hours = Get-CAInvSignInFrequencyHour -Policy $policy
        $frequency = $null -ne $hours -and $hours -lt 2160
        $reach = if (Test-CAInvPolicyKeepsUnmanagedOut -Policy $policy) { (Get-CAInvUnmanagedDeviceReach -Policy $policy).Reach } else { 'None' }
        $strengthId = [string](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
        $unread = [bool]$Strength.Error -and $strengthId -and (Test-CAInvPolicyRequiresMfa -Policy $policy -PhishingResistant -StrengthIds $strengthId) -and
            $strengthId -notlike '00000000-0000-0000-0000-00000000000*'
        $whole = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow Platforms).Count -eq 0
        $deviceWhole = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow DeviceFilter, Platforms).Count -eq 0
        $bucket = if (($whole -and ($strong -or $frequency)) -or ($deviceWhole -and $reach -eq 'All')) { 'Proven' }
            elseif ($deviceWhole -and $reach -in 'Part', 'Unknown') { 'Judge' }
            elseif ($whole -and $unread) { 'Unread' }
            elseif ($strong -or $frequency -or $reach -ne 'None') { 'Narrowed' }
        if ($bucket) { $sorted[$bucket] += $policy }
    }
    # Platforms count together: when one is left open, the policies that platforms limit are narrowed.
    $usable = @($sorted.Proven) + @($sorted.Judge) + @($sorted.Unread)
    $limited = @($usable | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter | Where-Object Condition -eq 'Platforms').Count -gt 0 })
    if ($limited.Count -gt 0 -and @(Get-CAInvPolicySlice -Policies $usable -Platform).Count -eq 0) {
        foreach ($bucket in 'Proven', 'Judge', 'Unread') { $sorted[$bucket] = @($sorted[$bucket] | Where-Object { $_ -notin $limited }) }
        $sorted.Narrowed += $limited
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
    context of a protected action (-Group context), on any scope. Custom roles count. -IncludeEligible adds the users
    that are eligible for such a role (see Get-CAInvScopedRoleHolder).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('policy', 'context')] [string] $Group,
        [Parameter(Mandatory)] [object] $Catalog,
        [switch] $IncludeEligible
    )
    Write-CAInvTrace 'helper Get-CAInvProtectedActionHolder'
    $map = [ordered]@{}
    foreach ($role in @($Catalog.Roles.Values | Where-Object IsEnabled | Sort-Object Name)) {
        $hits = @(if ($Group -eq 'context') { $role.Actions | Where-Object { $_ -eq 'microsoft.directory/resourceNamespaces/resourceActions/authenticationContext/update' } }
            else { $role.Actions | Where-Object { $_ -like 'microsoft.directory/conditionalAccessPolicies/*' -and $_ -notlike '*/read' } })
        if ($hits.Count -gt 0) { $map[$role.Id] = $role.Name }
    }
    Get-CAInvScopedRoleHolder -RoleMap $map -IncludeEligible:$IncludeEligible
}

function Get-CAInvContextCoverage {
    <#
    .SYNOPSIS
    Whether the policies of an authentication context that ask for extra verification cover all of -Holders.
    .DESCRIPTION
    Coverage is measured with every policy that may count, then with the proven ones only. A gap with all of them is
    proven. Passed needs the proven ones; a policy with an unread strength gives Skipped, a policy to judge Investigate.
    .OUTPUTS
    Verdict (Passed, Failed, Skipped or Investigate) and Coverage (of Get-CAInvUserCoverage).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [object] $Policy,
        [Parameter(Mandatory)] [object] $Holders
    )
    Write-CAInvTrace 'helper Get-CAInvContextCoverage'
    function Get-Coverage($Set) {
        $limited = @($Set | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow DeviceFilter | Where-Object Condition -eq 'Platforms').Count -gt 0 })
        $slices = @(if ($limited.Count -gt 0) { Get-CAInvPolicySlice -Policies $Set -Platform })
        $narrowed = @($Policy.Narrowed) + @(if ($slices.Count -eq 0) { $limited })
        Get-CAInvUserCoverage -Policies @($Set | Where-Object { $_ -notin $limited }) -Slices $slices -Narrowed $narrowed -Users $Holders.Users -Roles $Holders.Roles -RoleStates (Get-CAInvEligibleRoleState -Holders $Holders -Set $Set)
    }
    $any = @($Policy.Proven) + @($Policy.Judge) + @($Policy.Unread)
    $coverage = Get-Coverage $any
    if ($coverage.Verdict -eq 'Failed') { return [pscustomobject]@{ Verdict = 'Failed'; Coverage = $coverage } }
    $proven = if (@($Policy.Proven).Count -eq $any.Count) { $coverage } else { Get-Coverage @($Policy.Proven) }
    $verdict = if ($proven.Verdict -eq 'Passed') { 'Passed' }
        elseif (@($Policy.Unread).Count -eq 0 -and @($Policy.Judge).Count -gt 0 -and $coverage.Verdict -eq 'Passed') { 'Investigate' }
        else { 'Skipped' }
    [pscustomobject]@{ Verdict = $verdict; Coverage = $(if ($verdict -eq 'Skipped') { $coverage } else { $proven }) }
}
