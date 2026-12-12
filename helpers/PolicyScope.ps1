function Test-CAInvPolicyIncludesUser {
    <#
    .SYNOPSIS
    True when the user assignment of the policy includes the user: includeUsers holds 'All' or the user id, an
    included group has the user as a transitive member, or the policy includes any directory role.
    .DESCRIPTION
    Decides on inclusion only and ignores exclusions. Anything else does not include a member user: 'None',
    'AllAgentIdUsers', guests or external users only, or no user include at all (a policy for workload or agent
    identities). That way a policy aimed at agents is left out even when Graph returns no agent fields.
    Role membership is not resolved: any included role counts as including the user, the safe side for an
    emergency account that holds Global Administrator.
    -Membership maps group ids to transitive member ids (Read-CAInvIdentityMembership); a missing group is read.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [object] $Policy,
        [Parameter(Mandatory)] [string] $UserId,
        [hashtable] $Membership = @{}
    )
    $includeUsers = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @() | Where-Object { $_ })
    if ($includeUsers -contains 'All' -or $includeUsers -contains $UserId) { return $true }
    if (@(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeRoles' -Default @() | Where-Object { $_ }).Count -gt 0) { return $true }
    foreach ($groupId in @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeGroups' -Default @() | Where-Object { $_ })) {
        if (-not $Membership.ContainsKey($groupId)) {
            $Membership[$groupId] = @((Read-CAInvIdentityMembership -GroupIds @($groupId))[$groupId])
        }
        if ($UserId -in @($Membership[$groupId])) { return $true }
    }
    return $false
}
