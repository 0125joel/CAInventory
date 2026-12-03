function Read-CaiRegistrationCampaign {
    [CmdletBinding()]
    param()
    $policies = @(Read-CaiGraph 'policies/authenticationMethodsPolicy')
    if ($policies.Count -ne 1) { throw 'Authentication methods policy did not return exactly one object.' }
    $campaign = Get-CaiProperty $policies[0] 'registrationEnforcement.authenticationMethodsRegistrationCampaign'
    if (-not $campaign) { throw 'The registration campaign was not returned.' }
    $state = [string](Get-CaiProperty $campaign 'state' '')
    if ($state -notin @('enabled', 'disabled', 'default')) { throw "Unknown registration campaign state '$state'." }
    $include = @(Get-CaiProperty $campaign 'includeTargets' @())
    $exclude = @(Get-CaiProperty $campaign 'excludeTargets' @())
    $unknown = @(@($include) + @($exclude) | Where-Object { $_.targetType -notin @('user', 'group') -or -not $_.id })
    if ($unknown.Count -gt 0) { throw 'The registration campaign contains missing or unrecognized targeting.' }
    [pscustomobject]@{
        Raw = $campaign
        State = $state
        Include = $include
        Exclude = $exclude
        AllUsers = $state -eq 'default' -or @($include | Where-Object { $_.id -eq 'all_users' }).Count -gt 0
    }
}
