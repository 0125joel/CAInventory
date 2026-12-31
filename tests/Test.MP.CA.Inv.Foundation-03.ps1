function Test-MpCAInvFoundation03 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-03',Title='Security defaults status',Product='entra',Feature='user-settings',Area='authentication',ResourceType='Tenant',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'policies/identitySecurityDefaultsEnforcementPolicy')
        if ($policies.Count -ne 1) { throw 'Security defaults did not return exactly one policy.' }
        $enabled = Get-CAInvProperty $policies[0] 'isEnabled'
        if ($enabled -isnot [bool]) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'Security defaults could not be read: the setting is missing from the response.' -Evidence $policies -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All')
        }
        $rows = @([pscustomobject]@{ Setting = 'Security defaults'; Value = if ($enabled) { 'On' } else { 'Off' }; Wanted = 'Off' })
        # Without Entra ID P1 there is no Conditional Access to take over, and security defaults are what asks for MFA (Microsoft Learn).
        $licenses = $null
        try { $licenses = Get-CAInvLicense }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            return Complete-CAInvTest -Investigate -Undecided -KeepOnError -Summary "Security defaults are $(if ($enabled) { 'on' } else { 'off' }). The licenses could not be read, so it is not known whether Conditional Access can replace them: $($_.Exception.Message)" -Table $rows -Evidence $policies -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All')
        }
        if (-not $licenses.EntraIdP1 -and -not $enabled) {
            $fix = Format-CAInvFix -Goal 'turn security defaults on.' -Steps @(
                'Go to **Entra ID** > **Overview** > **Properties** and select **Manage security defaults**.'
                'Set **Security defaults** to **Enabled** and save.'
            ) -WatchOut 'Policies from an expired license keep working and stop security defaults from being turned on. Delete them just before you turn security defaults on.' -Link ([ordered]@{ 'Security defaults in Microsoft Entra ID' = 'https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults' })
            # Learn: if you can't use Conditional Access, enable security defaults. Per-user MFA can still apply; Foundation-04 reads that setting.
            $rows = @([pscustomobject]@{ Setting = 'Security defaults'; Value = 'Off'; Wanted = 'On' })
            return Complete-CAInvTest -Passed $false -Summary 'Security defaults are off, and the tenant has no Entra ID P1 license for Conditional Access. Per-user MFA can still apply: MP.CA.Inv.Foundation-04 reads that setting.' -Table $rows -Expected 'Security defaults are on while the tenant has no Entra ID P1 license for Conditional Access.' -Evidence $policies -Fix $fix
        }
        if ($enabled) {
            if (-not $licenses.EntraIdP1) {
                return Complete-CAInvTest -Skipped -SkipReason 'No Entra ID P1 license' -Summary 'Security defaults are on, and the tenant has no Entra ID P1 license for Conditional Access. Keep them on: they are what asks for MFA here.' -Evidence $policies -Fix 'Nothing to fix: keep security defaults on until the tenant has Entra ID P1 and your own policies are ready.'
            }
            $fix = Format-CAInvFix -Goal 'turn security defaults off and let your Conditional Access policies take over.' -Steps @(
                'Prepare policies that require MFA for all users and administrators and block legacy authentication.'
                'Go to **Entra ID** > **Overview** > **Properties** and select **Manage security defaults**.'
                'Set **Security defaults** to **Disabled**, choose the reason and save.'
                'Set the prepared policies to **On** straight away.'
            ) -WatchOut 'Turning security defaults off removes the MFA they ask for. Until your policies are on, nothing replaces it.' -Link ([ordered]@{ 'Security defaults in Microsoft Entra ID' = 'https://learn.microsoft.com/en-us/entra/fundamentals/security-defaults' })
            return Complete-CAInvTest -Passed $false -Summary 'Security defaults are on, and they cannot be combined with Conditional Access policies.' -Table $rows -Expected 'Security defaults are off before Conditional Access takes over.' -Evidence $policies -Fix $fix
        }
        Complete-CAInvTest -Passed $true -Summary 'Security defaults are off, so your Conditional Access policies apply.' -Table $rows -Evidence $policies -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Security defaults could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All') }
}
