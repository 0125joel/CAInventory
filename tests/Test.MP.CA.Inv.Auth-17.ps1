function Test-MpCAInvAuth17 {
    [MaesterTest(Id='MP.CA.Inv.Auth-17',Title='Smart lockout configuration',Product='entra',Feature='password-protection',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='T1110.001',Control=('cis-m365:5.2.3.8','cis-m365:5.2.3.9','nist-800-53-r5:AC-7'),Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-password-smart-lockout',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $settings = @(Read-CAInvGraph -Uri 'settings' -ApiVersion beta |
            Where-Object { $_.templateId -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' })
        if ($settings.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No explicit Password Rule Settings exist, so the Microsoft defaults apply: lockout after 10 failed attempts for 60 seconds, which meets the criterion (at most 10 attempts, at least 60 seconds).'
        }
        if ($settings.Count -ne 1) { throw 'More than one Password Rule Settings object was returned.' }
        $thresholds = @($settings[0].values | Where-Object { $_.name -eq 'LockoutThreshold' })
        $durations = @($settings[0].values | Where-Object { $_.name -eq 'LockoutDurationInSeconds' })
        if ($thresholds.Count -ne 1 -or $durations.Count -ne 1) {
            return Complete-CAInvTest -Skipped -Summary 'The setting does not contain exactly one lockout threshold and duration.'
        }
        $threshold = [int]::Parse([string]$thresholds[0].value)
        $duration = [int]::Parse([string]$durations[0].value)
        Complete-CAInvTest -Passed ($threshold -le 10 -and $duration -ge 60) `
            -Summary "Smart lockout threshold: $threshold attempts; duration: $duration seconds. Criterion: at most 10 attempts and at least 60 seconds."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Smart lockout could not be assessed: $($_.Exception.Message)" }
}
