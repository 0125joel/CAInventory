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
        # The table of today. Method and the snooze days are shown only when Graph returns them.
        $columns = [ordered]@{
            Status                               = $stateText
            Targets                              = $who
            Excluded                             = $(if ($exclude.Count -gt 0) { $exclude -join ', ' } else { '-' })
            'Registration required after snoozes' = $(if ($enforce -is [bool]) { $enforce } else { 'Not visible' })
        }
        if ($campaign.Method) { $columns['Method'] = $campaign.Method }
        $snooze = Get-CAInvProperty $campaign.Raw 'snoozeDurationInDays'
        if ($null -ne $snooze) { $columns['Snooze days'] = $snooze }
        $rows = @([pscustomobject]$columns)
        # Facts about the campaign, not verdicts: the summary says what state it is in.
        # A campaign that targets nobody reaches nobody; a campaign with only a deleted or unknown group as target reaches nobody that Graph can name.
        $reachable = @($campaign.Include | Where-Object { $_.id -eq 'all_users' -or $_.targetType -eq 'user' -or ($names[[string]$_.id] -and $names[[string]$_.id] -ne [string]$_.id -and $names[[string]$_.id] -notlike '* (deleted)') })
        # A group whose name could not be read may exist: only a group that Graph reports as gone comes before the snoozes.
        $unread = @(if ($campaign.State -eq 'enabled' -and $reachable.Count -eq 0) {
                foreach ($target in $campaign.Include) {
                    if ($names[[string]$target.id] -like '* (deleted)') { continue }
                    try { [void](Read-CAInvGraph -Uri "groups/$($target.id)?`$select=id"); $target }
                    catch { if (-not (Test-CAInvGraphNotFound $_)) { $target } }
                }
            })
        # V11 (Learn): unlimited snoozes are Microsoft's setting for passkeys, so only an Authenticator campaign is judged here.
        $unlimited = $enforce -eq $false -and $campaign.MethodKind -eq 'Authenticator'
        if ($campaign.State -eq 'enabled' -and $campaign.Include.Count -eq 0) { $summary = 'The registration campaign is on, but it has no target, so it reaches nobody.' }
        elseif ($campaign.State -eq 'enabled' -and $campaign.Include.Count -gt 0 -and $reachable.Count -eq 0 -and -not ($unlimited -and $unread.Count -gt 0)) { $summary = 'The registration campaign targets only a deleted or unknown group, so it is not known who is asked to register.' }
        elseif ($campaign.State -eq 'enabled' -and $unlimited) { $summary = 'The registration campaign is on, but people can snooze it as often as they like and never have to register.' }
        elseif ($campaign.State -eq 'enabled' -and $enforce -isnot [bool]) { $summary = 'The registration campaign is on, but Graph did not return whether registration is required after the snoozes.' }
        elseif ($campaign.State -eq 'enabled' -and $enforce -eq $false -and $campaign.MethodKind -notin @('Authenticator', 'Passkey')) { $summary = 'The registration campaign is on with unlimited snoozes, and Graph does not say which method it targets, so it is not known whether that is allowed.' }
        elseif ($campaign.State -eq 'enabled' -and $enforce -eq $false -and $campaign.MethodKind -eq 'Passkey') { $summary = 'The registration campaign is on for passkeys with unlimited snoozes. This check does not judge that for passkeys.' }
        elseif ($campaign.State -eq 'disabled') { $summary = 'The registration campaign is off, so nobody is asked to register and there is nothing to judge.' }
        elseif ($campaign.State -eq 'default') { $summary = 'The registration campaign is managed by Microsoft. When it targets passkeys, people can snooze without a limit.' }
        else { $summary = 'The registration campaign is on, and people have to register after the allowed snoozes.' }
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary $summary -Table $rows -Evidence $campaign.Raw -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-09` shows which service-like accounts the campaign would ask.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The registration campaign could not be read: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so the registration campaign can be checked.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
