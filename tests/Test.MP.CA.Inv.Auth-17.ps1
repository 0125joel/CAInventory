function Test-MpCAInvAuth17 {
    [MaesterTest(Id='MP.CA.Inv.Auth-17',Title='Smart lockout configuration',Product='entra',Feature='password-protection',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1110.001',Control=('cis-m365:5.2.3.8','cis-m365:5.2.3.9','nist-800-53-r5:AC-7'),Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $settings = @(Read-CAInvGraph -Uri 'settings' -ApiVersion beta |
            Where-Object { $_.templateId -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' })
        if ($settings.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No lockout settings are saved, so the Microsoft defaults apply: lockout after 10 failed attempts for 60 seconds. These are the defaults, not a value Microsoft recommends.'
        }
        if ($settings.Count -ne 1) { throw 'More than one Password Rule Settings object was returned.' }
        $thresholds = @($settings[0].values | Where-Object { $_.name -eq 'LockoutThreshold' })
        $durations = @($settings[0].values | Where-Object { $_.name -eq 'LockoutDurationInSeconds' })
        if ($thresholds.Count -ne 1 -or $durations.Count -ne 1) {
            return Complete-CAInvTest -Skipped -Summary 'The lockout settings do not hold exactly one threshold and one duration.'
        }
        $threshold = [int]::Parse([string]$thresholds[0].value)
        $duration = [int]::Parse([string]$durations[0].value)
        $passed = $threshold -le 10 -and $duration -ge 60
        $rows = @(
            [pscustomobject]@{ Setting = 'Failed attempts before lockout'; Current = $threshold; Required = 'At most 10 (Microsoft default)' }
            [pscustomobject]@{ Setting = 'Lockout duration'; Current = "$duration seconds"; Required = 'At least 60 seconds (Microsoft default)' }
        )
        if ($passed) {
            return Complete-CAInvTest -Passed $true -Summary "Smart lockout locks an account after $threshold failed attempts for $duration seconds, at least as strict as Microsoft's defaults (10 attempts, 60 seconds)." -Table $rows
        }
        Complete-CAInvTest -Passed $false -Summary "Smart lockout locks an account after $threshold failed attempts for $duration seconds, which gives an attacker more guesses than Microsoft's defaults (10 attempts, 60 seconds). Those are defaults, not a Microsoft recommendation." -Table $rows -Expected "Lockout after at most 10 failed attempts, for at least 60 seconds. These are Microsoft's defaults, used here as the bar; Microsoft documents them as defaults, not as a recommendation."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Smart lockout could not be read: $($_.Exception.Message)" -Expected 'The Password Rule Settings can be read.' }
}
