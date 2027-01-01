function Test-MpCAInvCondition20 {
    [MaesterTest(Id='MP.CA.Inv.Condition-20',Title='Users cannot create app passwords',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Tenant',Severity='Low',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-app-passwords',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All'
    try {
        $setting = @(Read-CAInvGraph 'policies/mfaServicePolicy' -ApiVersion beta)
        $allowed = if ($setting.Count -eq 1) { Get-CAInvProperty $setting[0] 'allowAppPasswords' } else { $null }
        if ($null -eq $allowed) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'Microsoft Graph did not return the app password setting, so it could not be checked.' -Fix (Get-CAInvReadFix -Permission $permission)
        }
        if ($allowed -isnot [bool]) {
            return Complete-CAInvTest -Investigate -Summary "Microsoft Graph returned '$allowed' for the app password setting, which this check does not know." -Fix 'Look under **Entra ID** > **Users** > **Per-user MFA** > **Service settings** > **App passwords**.'
        }
        $evidence = [pscustomobject]@{ allowAppPasswords = $allowed }
        $facts = [ordered]@{ 'Who can create them' = 'Only users with per-user MFA on Enforced (`MP.CA.Inv.Foundation-04`)'; 'Existing app passwords' = 'Not read; they keep working until an admin deletes them or legacy authentication is blocked (`MP.CA.Inv.Condition-10`)' }
        if (-not $allowed) {
            return Complete-CAInvTest -Passed $true -Summary 'Users cannot create app passwords.' -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $confirmation = Get-CAInvManualConfirmation -Id 'MP.CA.Inv.Condition-20'
        if ($confirmation.Valid) {
            return Complete-CAInvTest -Passed $true -Summary "Users can create app passwords, and a person confirmed on $($confirmation.Date) that this is needed." -Fact ([ordered]@{ 'Valid until' = [string]$confirmation.Expires }) -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $facts['Confirmation'] = ([string]$confirmation.Note).Trim()
        $fix = Format-CAInvFix -Goal 'move the apps that use an app password to modern authentication, then turn app passwords off.' -Steps @(
            'Find out which apps still use an app password, and by whom.'
            'Update or replace old mail and Office clients with clients that use modern authentication.'
            'Give your own apps and scripts an app registration that signs in with OAuth.'
            'Go to **Entra ID** > **Users** > **Per-user MFA** > **Service settings**.'
            'Under **App passwords**, do not allow users to create them, and save.'
            'Block legacy authentication (`MP.CA.Inv.Condition-10`), so that existing app passwords stop working.'
            'When an app still needs them and you accept that, add `MP.CA.Inv.Condition-20=yyyy-MM-dd`, with the date of the review, to `CAInventory.ManualConfirmations`. It is valid for 365 days.'
        ) -WatchOut @(
            'Apps that still use an app password stop working when legacy authentication is blocked.'
            'After the option is off, users can no longer delete their own app passwords; an Authentication Administrator can, under **Per-user MFA**.'
        ) -Link ([ordered]@{ 'App passwords' = 'https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-app-passwords' })
        Complete-CAInvTest -Investigate -Summary 'The MFA service settings allow app passwords, which skip the MFA prompt. Check whether an app still needs them.' -Fact $facts -Expected 'Users cannot create app passwords.' -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "The app password setting could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
