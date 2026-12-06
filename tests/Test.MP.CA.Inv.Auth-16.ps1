function Test-MpCAInvAuth16 {
    [MaesterTest(Id='MP.CA.Inv.Auth-16',Title='Password protection (banned password list)',Product='entra',Feature='password-protection',Area='authentication',ResourceType='Policy',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-password-ban-bad',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $settings = @(Read-CAInvGraph -Uri 'settings' -ApiVersion beta |
            Where-Object { $_.templateId -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' })
        if ($settings.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No explicit Password Rule Settings exist, so the Microsoft defaults apply: the global banned password list is always enforced. A custom banned list is not configured; its content is not verified.'
        }
        if ($settings.Count -ne 1) { throw 'More than one Password Rule Settings object was returned.' }
        $values = @($settings[0].values | Where-Object { $_.name -eq 'EnableBannedPasswordCheck' })
        if ($values.Count -gt 1) { throw 'Banned password setting was returned more than once.' }
        $enabled = if ($values.Count -eq 0) { $true } else { [bool]::Parse([string]$values[0].value) }
        Complete-CAInvTest -Passed $enabled -Summary "Banned password checking enabled: $enabled. This does not verify custom-list content."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Password protection could not be assessed: $($_.Exception.Message)" }
}
