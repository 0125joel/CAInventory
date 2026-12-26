function Test-MpCAInvAuth16 {
    [MaesterTest(Id='MP.CA.Inv.Auth-16',Title='Password protection (banned password list)',Product='entra',Feature='password-protection',Area='authentication',ResourceType='Policy',Severity='Medium',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control=('cis-m365:5.2.3.2'),Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-password-ban-bad',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $permission = 'GroupSettings.Read.All'
    try {
        # The global banned password list always applies and cannot be turned off; the tenant's choice is the custom list.
        $expected = 'Enforce custom list is on and the list holds terms such as your brand, product and location names.'
        $settings = @(Read-CAInvGraph -Uri 'settings' -ApiVersion beta |
            Where-Object { $_.templateId -eq '5cf42378-d67d-4f36-ba46-e8b86229381d' })
        function Get-Auth16ListFix { param($Goal) Format-CAInvFix -Goal $Goal -Steps @(
                'Go to **Entra ID** > **Authentication methods** > **Password protection**.'
                'Set the values below and save.'
                'Use words attackers try first: brand, product, place and building names, and common abbreviations. Each term has 4 to 16 characters, at most 1000 terms. You do not have to add variants such as a zero instead of an o.'
            ) -Settings ([ordered]@{ 'Enforce custom list' = 'Yes'; 'Custom banned password list' = 'Your own terms' }) -WatchOut 'The list counts for new passwords. Current passwords do not change.' -Link ([ordered]@{ 'Configure custom banned passwords' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/tutorial-configure-custom-password-protection' })
        }
        # The custom list needs Entra ID P1 (Learn). A license that cannot be read hides no gap.
        $p1 = try { (Get-CAInvLicense).EntraIdP1 } catch { if (-not (Test-CAInvReadError -ErrorRecord $_)) { throw }; $true }
        $free = @{ SkipReason = 'No Entra ID P1'; Summary = "This tenant has no Entra ID P1, which a custom banned password list needs. Only Microsoft's global list applies."; Fix = 'Nothing to fix without Entra ID P1. The global banned password list always works.' }
        if ($settings.Count -eq 0) {
            if (-not $p1) { return Complete-CAInvTest -Skipped @free }
            return Complete-CAInvTest -Passed $false -Summary "No custom banned password list is set, so your organization's own names are allowed in passwords." -Table @([pscustomobject]@{ Setting = 'Enforce custom list'; Value = 'Not configured'; Needed = 'On' }, [pscustomobject]@{ Setting = 'Terms in the custom list'; Value = 0; Needed = 'At least 1' }) -Expected $expected -Evidence @([pscustomobject]@{ passwordRuleSettings = 'none returned' }) -Fix (Get-Auth16ListFix 'turn on a custom banned password list with your own terms.')
        }
        if ($settings.Count -ne 1) { throw 'More than one Password Rule Settings object was returned.' }
        $values = @($settings[0].values | Where-Object { $_.name -eq 'EnableBannedPasswordCheck' })
        if ($values.Count -gt 1) { throw 'Banned password setting was returned more than once.' }
        # The template default of EnableBannedPasswordCheck is true.
        $enabled = if ($values.Count -eq 0) { $true } else { [bool]::Parse([string]$values[0].value) }
        $list = [string](@($settings[0].values | Where-Object { $_.name -eq 'BannedPasswordList' } | ForEach-Object { $_.value }) | Select-Object -First 1)
        $terms = @($list -split "`t" | Where-Object { $_.Trim() }).Count
        $rows = @([pscustomobject]@{ Setting = 'Enforce custom list'; Value = $(if ($enabled) { 'On' } else { 'Off' }); Needed = 'On' }, [pscustomobject]@{ Setting = 'Terms in the custom list'; Value = $terms; Needed = 'At least 1' })
        $evidence = @(Get-CAInvPasswordRuleEvidence -Setting $settings[0])
        if (-not $p1 -and (-not $enabled -or $terms -eq 0)) { return Complete-CAInvTest -Skipped @free -Table $rows -Evidence $evidence }
        if (-not $enabled) {
            return Complete-CAInvTest -Passed $false -Summary "The custom banned password list is not enforced$(if ($terms -gt 0) { ", so its $(Format-CAInvCount $terms 'term') $(if ($terms -eq 1) { 'is' } else { 'are' }) ignored" })." -Table $rows -Expected $expected -Evidence $evidence -Fix (Get-Auth16ListFix 'enforce the custom banned password list.')
        }
        if ($terms -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary "The custom banned password list is on but empty, so only Microsoft's global list applies." -Table $rows -Expected $expected -Evidence $evidence -Fix (Get-Auth16ListFix 'add your own terms to the custom banned password list.')
        }
        Complete-CAInvTest -Passed $true -Summary "The custom banned password list is enforced with $(Format-CAInvCount $terms 'term'), on top of Microsoft's global list." -Table $rows -Evidence $evidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Password protection could not be read: $($_.Exception.Message)" -Expected 'The Password Rule Settings can be read and hold one banned password setting.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
