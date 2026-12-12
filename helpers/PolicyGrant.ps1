function Test-CAInvPolicyEnabled {
    # Only enabled policies enforce. Report-only (enabledForReportingButNotEnforced) and disabled never count.
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    return [string](Get-CAInvProperty -InputObject $Policy -Path 'state' -Default '') -eq 'enabled'
}

function Test-CAInvPolicyRequiresMfa {
    <#
    .SYNOPSIS
    True when the grant controls always require MFA or an authentication strength.
    .DESCRIPTION
    With operator OR, any other selected control (compliant device, approved app, terms of use) is an
    alternative that satisfies the policy without MFA, so the policy only counts when MFA or the strength is
    the single control. Block is not MFA: use Test-CAInvPolicyBlocks for that.
    With -PhishingResistant only an authentication strength counts, and its id must be in -StrengthIds.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [switch] $PhishingResistant,
        [string[]] $StrengthIds = @()
    )
    $controls = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ })
    $strengthId = [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.authenticationStrength.id' -Default '')
    $operator = [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default 'AND')
    $otherControls = @($controls | Where-Object { $_ -ne 'mfa' })
    $termsOfUse = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.termsOfUse' -Default @() | Where-Object { $_ })
    if ($termsOfUse.Count -gt 0) { $otherControls += 'termsOfUse' }

    if ($PhishingResistant) {
        if (-not $strengthId -or $strengthId -notin $StrengthIds) { return $false }
        $required = $true
        $alternatives = $otherControls.Count + [int]($controls -contains 'mfa')
    }
    else {
        $required = ($controls -contains 'mfa') -or [bool]$strengthId
        $alternatives = $otherControls.Count + [int](($controls -contains 'mfa') -and [bool]$strengthId)
    }
    if (-not $required) { return $false }
    if ($operator -eq 'OR' -and $alternatives -gt 0) { return $false }
    return $true
}

function Test-CAInvPolicyBlocks {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [object] $Policy)
    return @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @()) -contains 'block'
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

function Test-CAInvPolicyIncludesRoles {
    <#
    .SYNOPSIS
    True when the policy includes all users, or every role template id in -RoleTemplateIds.
    .DESCRIPTION
    Excluded roles are subtracted: a role that is both included and excluded is not covered.
    Use -Any to accept a policy that includes at least one of the roles.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string[]] $RoleTemplateIds,
        [switch] $Any
    )
    $includeUsers = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @())
    $includeRoles = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @())
    $excludeRoles = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.excludeRoles' -Default @())
    $covered = @($RoleTemplateIds | Where-Object {
            ($includeUsers -contains 'All' -or $includeRoles -contains $_) -and $excludeRoles -notcontains $_
        })
    if ($Any) { return $covered.Count -gt 0 }
    return $covered.Count -eq $RoleTemplateIds.Count
}

function Get-CAInvUncoveredRoles {
    <#
    .SYNOPSIS
    The roles from -RoleTemplateIds that the policies in -Policies do not cover, as objects with RoleId, HolderIds
    and ReadError.
    .DESCRIPTION
    A role that no policy includes (Test-CAInvPolicyIncludesRoles) is uncovered as a whole and has no HolderIds.
    When every policy that includes the role also excludes roles, the active holders of the excluded roles are read
    (Get-CAInvRoleHolderIds), and when some user is left out by each of those policies, the holders of the role
    too: a holder that actively holds a role excluded by each of those policies is not covered, and the role is
    returned with those HolderIds. A role without active holders is covered by the
    role-level test. When the holders cannot be read, the role is returned with ReadError.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [object[]] $Policies,
        [Parameter(Mandatory)] [string[]] $RoleTemplateIds,
        [hashtable] $Membership = @{}
    )
    foreach ($role in $RoleTemplateIds) {
        $including = @($Policies | Where-Object { Test-CAInvPolicyIncludesRoles -Policy $_ -RoleTemplateIds @($role) })
        if ($including.Count -eq 0) {
            [pscustomobject]@{ RoleId = $role; HolderIds = @(); ReadError = '' }
            continue
        }
        if (@($including | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ }).Count -eq 0 }).Count -gt 0) { continue }
        try {
            # Users that every including policy leaves out through an excluded role; only then are the holders read.
            $dropped = $null
            foreach ($policy in $including) {
                $ids = @(foreach ($excluded in @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeRoles' -Default @() | Where-Object { $_ })) {
                        Get-CAInvRoleHolderIds -RoleId ([string]$excluded) -Membership $Membership
                    })
                $dropped = @(if ($null -eq $dropped) { $ids | Select-Object -Unique } else { $dropped | Where-Object { $_ -in $ids } })
                if ($dropped.Count -eq 0) { break }
            }
            if ($dropped.Count -eq 0) { continue }
            $left = @(Get-CAInvRoleHolderIds -RoleId $role -Membership $Membership | Where-Object { $_ -in $dropped })
            if ($left.Count -gt 0) { [pscustomobject]@{ RoleId = $role; HolderIds = $left; ReadError = '' } }
        }
        catch { [pscustomobject]@{ RoleId = $role; HolderIds = @(); ReadError = [string]$_.Exception.Message } }
    }
}

function Test-CAInvPolicyIncludesApplication {
    <#
    .SYNOPSIS
    True when the policy targets the application value (an appId or a keyword such as MicrosoftAdminPortals),
    either directly or through 'All', and does not exclude it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $Application
    )
    $include = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.includeApplications' -Default @())
    $exclude = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.excludeApplications' -Default @())
    return ($include -contains 'All' -or $include -contains $Application) -and $exclude -notcontains $Application
}
