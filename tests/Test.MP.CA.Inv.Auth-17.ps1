function Test-MpCAInvAuth17 {
    [MaesterTest(Id='MP.CA.Inv.Auth-17',Title='Smart lockout configuration',Product='entra',Feature='password-protection',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1110.001',Control=('cis-m365:5.2.3.8','cis-m365:5.2.3.9','nist-800-53-r5:AC-7'),Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $permission = 'GroupSettings.Read.All'
    try {
        $settings = @(Read-CAInvGraph -Uri 'settings' -ApiVersion beta |
            Where-Object { $_.templateId -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' })
        $link = [ordered]@{ 'Smart lockout' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout' }
        if ($settings.Count -eq 0) {
            $rows = @(
                [pscustomobject]@{ Setting = 'Failed attempts before lockout'; Current = '10, or 3 in Azure US Government (default, not saved)'; Required = 'At most 10 (Microsoft default)' }
                [pscustomobject]@{ Setting = 'Lockout duration'; Current = '60 seconds (default, not saved)'; Required = 'At least 60 seconds (Microsoft default)' }
            )
            return Complete-CAInvTest -Passed $true -Summary 'No lockout settings are saved, so the defaults apply: 10 attempts (3 in Azure US Government), 60 seconds. This is a default, not a value Microsoft recommends.' -Table $rows -Evidence @([pscustomobject]@{ passwordRuleSettings = 'none returned' }) -Fix 'Nothing to fix.'
        }
        if ($settings.Count -ne 1) { throw 'More than one Password Rule Settings object was returned.' }
        $thresholds = @($settings[0].values | Where-Object { $_.name -eq 'LockoutThreshold' })
        $durations = @($settings[0].values | Where-Object { $_.name -eq 'LockoutDurationInSeconds' })
        $evidence = @(Get-CAInvPasswordRuleEvidence -Setting $settings[0])
        if ($thresholds.Count -ne 1 -or $durations.Count -ne 1) {
            $fix = Format-CAInvFix -Goal 'save both lockout values, so there is one of each to judge.' -Steps @(
                'Go to **Entra ID** > **Authentication methods** > **Password protection**.'
                'Set **Lockout threshold** and **Lockout duration in seconds** and save.'
                'Run the test again.'
            ) -Link $link
            return Complete-CAInvTest -Investigate -Undecided -Summary 'The lockout settings do not hold exactly one threshold and one duration.' -Evidence $evidence -Fix $fix
        }
        $threshold = [int]::Parse([string]$thresholds[0].value)
        $duration = [int]::Parse([string]$durations[0].value)
        $passed = $threshold -le 10 -and $duration -ge 60
        $rows = @(
            [pscustomobject]@{ Setting = 'Failed attempts before lockout'; Current = $threshold; Required = 'At most 10 (Microsoft default)' }
            [pscustomobject]@{ Setting = 'Lockout duration'; Current = "$duration seconds"; Required = 'At least 60 seconds (Microsoft default)' }
        )
        if ($passed) {
            return Complete-CAInvTest -Passed $true -Summary "Accounts lock after $threshold failed attempts for $duration seconds, at least as strict as Microsoft's defaults." -Table $rows -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $fix = Format-CAInvFix -Goal 'lock out after at most 10 failed attempts, for at least 60 seconds.' -Steps @(
            'Go to **Entra ID** > **Authentication methods** > **Password protection**.'
            'Set the values below and save.'
        ) -Settings ([ordered]@{ 'Lockout threshold' = '10 or fewer'; 'Lockout duration in seconds' = '60 or more' }) -WatchOut 'Do your accounts also sign in to Active Directory? Keep the threshold in Entra lower than there, and the duration longer.' -Link $link
        Complete-CAInvTest -Passed $false -Summary "Accounts lock after $threshold failed attempts for $duration seconds, weaker than Microsoft's defaults. A default is not a Microsoft recommendation." -Table $rows -Expected "Lockout after at most 10 failed attempts, for at least 60 seconds: Microsoft's defaults, used here as the bar." -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Smart lockout could not be read: $($_.Exception.Message)" -Expected 'The Password Rule Settings can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
