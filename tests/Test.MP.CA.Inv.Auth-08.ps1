function Test-MpCAInvAuth08 {
    [MaesterTest(Id='MP.CA.Inv.Auth-08',Title='Registration campaign status and configuration',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',Tag=('Auth','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        $enforce = Get-CAInvProperty $campaign.Raw 'enforceRegistrationAfterAllowedSnoozes'
        $groupIds = @(@($campaign.Include) + @($campaign.Exclude) | Where-Object { $_.targetType -eq 'group' -and $_.id -ne 'all_users' } | ForEach-Object { [string]$_.id })
        $names = Resolve-CAInvName -Id $groupIds
        $include = @(foreach ($target in @($campaign.Include)) {
            if ($target.id -eq 'all_users') { 'All users' } elseif ($names[[string]$target.id] -and $names[[string]$target.id] -ne [string]$target.id) { $names[[string]$target.id] } else { 'a deleted or unknown group' }
        })
        $exclude = @(foreach ($target in @($campaign.Exclude)) {
            if ($names[[string]$target.id] -and $names[[string]$target.id] -ne [string]$target.id) { $names[[string]$target.id] } elseif ($target.targetType -eq 'group') { 'a deleted or unknown group' } else { 'an unknown user' }
        })
        $stateText = switch ($campaign.State) { 'enabled' { 'On' } 'disabled' { 'Off' } default { 'Managed by Microsoft' } }
        $who = if ($campaign.State -eq 'default') { 'Not visible' } elseif ($include.Count -eq 0) { 'No one' } else { $include -join ', ' }
        if ($exclude.Count -gt 0) { $who += "; excluding $($exclude -join ', ')" }
        $rows = @([pscustomobject]@{
            Status                       = $stateText
            Targets                      = $who
            'Registration required after snoozes' = $(if ($enforce -is [bool]) { $enforce } else { 'Not visible' })
        })
        if ($campaign.State -eq 'enabled' -and $enforce -eq $false) {
            return Complete-CAInvTest -Passed $false -Summary 'The registration campaign is on, but people can snooze it as often as they like and never have to register.' -Table $rows -Expected 'The campaign requires registration after the allowed snoozes (enforceRegistrationAfterAllowedSnoozes is true).' -Evidence $campaign.Raw
        }
        if ($campaign.State -eq 'enabled' -and $enforce -isnot [bool]) {
            return Complete-CAInvTest -Skipped -SkipReason 'Setting not returned' -Summary 'The registration campaign is on, but Graph did not return whether registration is required after the allowed snoozes, so this cannot be determined.' -Table $rows -Evidence $campaign.Raw
        }
        if ($campaign.State -eq 'default') {
            return Complete-CAInvTest -Skipped -SkipReason 'Managed by Microsoft' -Summary 'The registration campaign is managed by Microsoft, which sets the method and the snoozes. When it targets passkeys, people can snooze without a limit.' -Table $rows -Evidence $campaign.Raw
        }
        Complete-CAInvTest -Passed $true -Summary "The registration campaign is $($stateText.ToLowerInvariant())." -Table $rows -Evidence $campaign.Raw
    }
    catch { Complete-CAInvTest -Investigate -Summary "The registration campaign could not be read: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so the registration campaign can be checked.' }
}
