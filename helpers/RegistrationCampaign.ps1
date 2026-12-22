function Read-CAInvRegistrationCampaign {
    [CmdletBinding()]
    param()
    Write-CAInvTrace 'helper Read-CAInvRegistrationCampaign'
    $policies = @(Read-CAInvGraph 'policies/authenticationMethodsPolicy')
    if ($policies.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
    $campaign = Get-CAInvProperty $policies[0] 'registrationEnforcement.authenticationMethodsRegistrationCampaign'
    if (-not $campaign) { throw 'The registration campaign was not returned.' }
    $state = [string](Get-CAInvProperty $campaign 'state' '')
    if ($state -notin @('enabled', 'disabled', 'default')) { throw "Unknown registration campaign state '$state'." }
    $include = @(Get-CAInvProperty $campaign 'includeTargets' @())
    $exclude = @(Get-CAInvProperty $campaign 'excludeTargets' @())
    $unknown = @(@($include) + @($exclude) | Where-Object { $_.targetType -notin @('user', 'group') -or -not $_.id })
    if ($unknown.Count -gt 0) { throw 'The registration campaign contains missing or unrecognized targeting.' }
    [pscustomobject]@{
        Raw = $campaign
        State = $state
        Include = $include
        Exclude = $exclude
        AllUsers = ($state -eq 'default' -and $include.Count -eq 0) -or @($include | Where-Object { $_.id -eq 'all_users' }).Count -gt 0
    }
}
