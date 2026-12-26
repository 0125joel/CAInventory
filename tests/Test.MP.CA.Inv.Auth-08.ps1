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
        $rows = @([pscustomobject]@{
            Status                       = $stateText
            Targets                      = $who
            Excluded                     = $(if ($exclude.Count -gt 0) { $exclude -join ', ' } else { '-' })
            'Registration required after snoozes' = $(if ($enforce -is [bool]) { $enforce } else { 'Not visible' })
        })
        $link = [ordered]@{ 'Run a registration campaign' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign' }
        $where = 'Go to **Entra ID** > **Authentication methods** > **Registration campaign** and select **Edit**.'
        # V11 (Learn): unlimited snoozes are Microsoft's setting for passkeys, so only an Authenticator campaign is judged here.
        if ($campaign.State -eq 'enabled' -and $enforce -eq $false -and $campaign.MethodKind -eq 'Authenticator') {
            $fix = Format-CAInvFix -Goal 'make people register after the allowed snoozes.' -Steps @(
                $where
                'Turn on **Limited number of snoozes** and save.'
            ) -WatchOut 'Exclude your emergency accounts and service accounts first: they are asked to register too.' -Link $link
            return Complete-CAInvTest -Passed $false -Summary 'The registration campaign is on, but people can snooze it as often as they like and never have to register.' -Table $rows -Expected 'The campaign requires registration after the allowed snoozes.' -Evidence $campaign.Raw -Fix $fix
        }
        if ($campaign.State -eq 'enabled' -and $enforce -isnot [bool]) {
            $fix = Format-CAInvFix -Goal 'check the snooze setting by hand.' -Steps @(
                $where
                '**Limited number of snoozes** must be on.'
                'Run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Skipped -SkipReason 'Setting not returned' -Summary 'The registration campaign is on, but Graph did not return whether registration is required after the snoozes.' -Table $rows -Evidence $campaign.Raw -Fix $fix
        }
        if ($campaign.State -eq 'enabled' -and $enforce -eq $false -and $campaign.MethodKind -notin @('Authenticator', 'Passkey')) {
            $fix = Format-CAInvFix -Goal 'find out which method the campaign targets.' -Steps @(
                $where
                'Look at the **Authentication method** that is selected. Run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary 'The registration campaign is on with unlimited snoozes, and Graph does not say which method it targets, so it is not known whether that is allowed.' -Table $rows -Expected 'Microsoft Authenticator campaigns require registration after the allowed snoozes; unlimited snoozes are the Microsoft setting for passkeys.' -Evidence $campaign.Raw -Fix $fix
        }
        # A campaign with only a deleted or unknown group as target reaches nobody that Graph can name: not Passed.
        $reachable = @($campaign.Include | Where-Object { $_.id -eq 'all_users' -or $_.targetType -eq 'user' -or ($names[[string]$_.id] -and $names[[string]$_.id] -ne [string]$_.id) })
        if ($campaign.State -eq 'enabled' -and $campaign.Include.Count -gt 0 -and $reachable.Count -eq 0) {
            $fix = Format-CAInvFix -Goal 'let the campaign target groups that exist.' -Steps @(
                $where
                'Under **Include**, select a group that exists, or **All users**. Run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Summary 'The registration campaign targets only a deleted or unknown group, so it is not known who is asked to register.' -Table $rows -Expected 'The campaign targets the people who must register.' -Evidence $campaign.Raw -Fix $fix
        }
        if ($campaign.State -eq 'default') {
            return Complete-CAInvTest -Skipped -NothingToJudge -SkipReason 'Managed by Microsoft' -Summary 'The registration campaign is managed by Microsoft. When it targets passkeys, people can snooze without a limit.' -Table $rows -Evidence $campaign.Raw -Fix 'Nothing to fix: Microsoft sets the method and the snoozes. To choose them yourself, set the state to **Enabled** under **Entra ID** > **Authentication methods** > **Registration campaign**.'
        }
        $summary = if ($campaign.State -ne 'enabled') { 'The registration campaign is off.' }
            elseif ($enforce -eq $false) { 'The registration campaign is on for passkeys, and people can snooze without a limit, as Microsoft sets it for passkeys.' }
            else { 'The registration campaign is on, and people have to register after the allowed snoozes.' }
        Complete-CAInvTest -Passed $true -Summary $summary -Table $rows -Evidence $campaign.Raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The registration campaign could not be read: $($_.Exception.Message)" -Expected 'The authentication methods policy can be read, so the registration campaign can be checked.' -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
