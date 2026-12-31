function Test-MpCAInvCondition18 {
    [MaesterTest(Id='MP.CA.Inv.Condition-18',Title='Remember MFA on trusted devices is off',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Tenant',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-session-lifetime',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'Organization.Read.All'
    try {
        $setting = @(Read-CAInvGraph 'policies/mfaServicePolicy' -ApiVersion beta)
        $enabled = if ($setting.Count -eq 1) { Get-CAInvProperty $setting[0] 'rememberMfaOnTrustedDevice.isEnabled' } else { $null }
        if ($null -eq $enabled) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'Microsoft Graph did not return the Remember MFA setting, so it could not be checked.' -Fix (Get-CAInvReadFix -Permission $permission)
        }
        if ($enabled -isnot [bool]) {
            return Complete-CAInvTest -Investigate -Summary "Microsoft Graph returned '$enabled' for Remember MFA, which this check does not know." -Fix 'Look under **Entra ID** > **Users** > **Per-user MFA** > **Service settings** whether users can remember multifactor authentication.'
        }
        $days = Get-CAInvProperty $setting[0] 'rememberMfaOnTrustedDevice.allowedNumberOfDays'
        $evidence = [pscustomobject]@{ isEnabled = $enabled; allowedNumberOfDays = $days }
        if (-not $enabled) {
            return Complete-CAInvTest -Passed $true -Summary 'Remember MFA on trusted devices is off.' -Evidence $evidence -Fix 'Nothing to fix.'
        }
        if (-not (Get-CAInvLicense).EntraIdP1) {
            return Complete-CAInvTest -Skipped -Summary 'Remember MFA is on, but the tenant has no Entra ID P1, so sign-in frequency cannot replace it.' -Evidence $evidence -Fix 'This check does not judge the setting without Entra ID P1. Microsoft then advises to keep **Show option to remain signed in** on instead: [Reauthentication prompts](https://learn.microsoft.com/en-us/entra/identity/authentication/concepts-azure-multi-factor-authentication-prompts-session-lifetime).'
        }
        # The gap is proven; the policies only say whether it also clashes with a sign-in frequency.
        $table = @()
        $facts = [ordered]@{ 'Remembered for' = (Format-CAInvCount ([int]$days) 'day') }
        try {
            $frequency = @(Read-CAInvGraph 'identity/conditionalAccess/policies' | Where-Object { (Test-CAInvPolicyEnabled $_) -and (Get-CAInvProperty $_ 'sessionControls.signInFrequency.isEnabled' $false) -eq $true })
            $table = @($frequency | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
            $clash = if ($frequency.Count -gt 0) { " $(Format-CAInvCount $frequency.Count 'policy' 'policies') that $(if ($frequency.Count -eq 1) { 'is' } else { 'are' }) on $(if ($frequency.Count -eq 1) { 'sets' } else { 'set' }) a sign-in frequency, which clashes with it." } else { '' }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $clash = ''
            $facts['Not checked'] = 'The policies could not be read, so a clash with sign-in frequency is not known.'
        }
        $fix = Format-CAInvFix -Goal 'turn Remember MFA off and let sign-in frequency decide how often users do MFA.' -Steps @(
            'Check whether a policy needs a sign-in frequency for what Remember MFA did now.'
            'Go to **Entra ID** > **Users** and select **Per-user MFA**.'
            'Open **Service settings**, clear **Allow users to remember multifactor authentication on devices they trust** and save.'
        ) -WatchOut 'Users can be asked for MFA more often, above all users with legacy per-user MFA (`MP.CA.Inv.Foundation-04`).' -Link ([ordered]@{ 'Adaptive session lifetime' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-session-lifetime' })
        Complete-CAInvTest -Passed $false -Summary "Users can skip MFA on a device they trust, because Remember MFA is on.$clash" -Table $table -Fact $facts -Expected 'Remember MFA on trusted devices is off.' -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "The Remember MFA setting could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
