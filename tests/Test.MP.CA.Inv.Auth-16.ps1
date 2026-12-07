function Test-MpCAInvAuth16 {
    [MaesterTest(Id='MP.CA.Inv.Auth-16',Title='Password protection (banned password list)',Product='entra',Feature='password-protection',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control=('cis-m365:5.2.3.2'),Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-password-ban-bad',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        # The global banned password list always applies and cannot be turned off; the tenant's choice is the custom list.
        $expected = 'Enforce custom list is on and the list holds the terms attackers try first for your organization: brand, product and location names. Set it under Authentication methods, Password protection.'
        $settings = @(Read-CAInvGraph -Uri 'settings' -ApiVersion beta |
            Where-Object { $_.templateId -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' })
        if ($settings.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary "No custom banned password list is set, so only Microsoft's global list applies and your organization's own names are allowed in passwords." -Table @([pscustomobject]@{ Setting = 'Enforce custom list'; Value = 'Not configured' }, [pscustomobject]@{ Setting = 'Terms in the custom list'; Value = 0 }) -Expected $expected
        }
        if ($settings.Count -ne 1) { throw 'More than one Password Rule Settings object was returned.' }
        $values = @($settings[0].values | Where-Object { $_.name -eq 'EnableBannedPasswordCheck' })
        if ($values.Count -gt 1) { throw 'Banned password setting was returned more than once.' }
        # The template default of EnableBannedPasswordCheck is true.
        $enabled = if ($values.Count -eq 0) { $true } else { [bool]::Parse([string]$values[0].value) }
        $list = [string](@($settings[0].values | Where-Object { $_.name -eq 'BannedPasswordList' } | ForEach-Object { $_.value }) | Select-Object -First 1)
        $terms = @($list -split "`t" | Where-Object { $_.Trim() }).Count
        $rows = @([pscustomobject]@{ Setting = 'Enforce custom list'; Value = $(if ($enabled) { 'On' } else { 'Off' }) }, [pscustomobject]@{ Setting = 'Terms in the custom list'; Value = $terms })
        if (-not $enabled) {
            return Complete-CAInvTest -Passed $false -Summary "The custom banned password list is not enforced, so only Microsoft's global list applies$(if ($terms -gt 0) { " and the $(Format-CAInvCount $terms 'term') in your list $(if ($terms -eq 1) { 'is' } else { 'are' }) ignored" })." -Table $rows -Expected $expected
        }
        if ($terms -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary "The custom banned password list is on but empty, so only Microsoft's global list applies." -Table $rows -Expected $expected
        }
        Complete-CAInvTest -Passed $true -Summary "The custom banned password list is enforced with $(Format-CAInvCount $terms 'term'), on top of Microsoft's global list." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Password protection could not be read: $($_.Exception.Message)" -Expected 'The Password Rule Settings can be read and hold one banned password setting.' }
}
