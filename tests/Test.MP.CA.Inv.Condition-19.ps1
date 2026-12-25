function Test-MpCAInvCondition19 {
    [MaesterTest(Id='MP.CA.Inv.Condition-19',Title='No MFA trusted IPs in the service settings',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Tenant',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'Organization.Read.All'
    try {
        $setting = @(Read-CAInvGraph 'policies/mfaServicePolicy' -ApiVersion beta)
        $trusted = if ($setting.Count -eq 1) { Get-CAInvProperty $setting[0] 'trustedIps' } else { $null }
        # An empty list and a missing property look alike through Get-CAInvProperty, so look for the property itself.
        if ($null -eq $trusted -or -not $trusted.PSObject.Properties['ips'] -or $null -eq $trusted.PSObject.Properties['skipMfaForFederatedUsers'].Value) {
            return Complete-CAInvTest -Skipped -Summary 'Microsoft Graph did not return the MFA trusted IPs, so they could not be checked.' -Fix (Get-CAInvReadFix -Permission $permission)
        }
        $federated = $trusted.skipMfaForFederatedUsers
        if ($federated -isnot [bool]) {
            return Complete-CAInvTest -Investigate -Summary "Microsoft Graph returned '$federated' for the federated users option, which this check does not know." -Fix 'Look under **Entra ID** > **Users** > **Per-user MFA** > **Service settings** > **Trusted IPs**.'
        }
        # Only the number is kept: the addresses are not needed for the verdict.
        $ranges = @($trusted.ips | Where-Object { $_ }).Count
        $passwords = Get-CAInvProperty $setting[0] 'allowAppPasswords'
        $evidence = [pscustomobject]@{ trustedIpRanges = $ranges; skipMfaForFederatedUsers = $federated; allowAppPasswords = $passwords }
        $facts = [ordered]@{ 'Trusted IP ranges' = "$ranges"; 'Federated users on the intranet' = $(if ($federated) { 'Skip MFA' } else { 'Not skipped' }) }
        if ($passwords -is [bool]) { $facts['App passwords'] = $(if ($passwords) { 'Users can create them (not judged)' } else { 'Users cannot create them (not judged)' }) }
        if ($ranges -eq 0 -and -not $federated) {
            return Complete-CAInvTest -Passed $true -Summary 'The MFA service settings skip MFA for no network.' -Fact $facts -Evidence $evidence -Fix 'Nothing to fix.'
        }
        # Learn: the trusted IPs feature needs Entra ID P1. Without it the settings skip nothing.
        if (-not (Get-CAInvLicense).EntraIdP1) {
            return Complete-CAInvTest -Skipped -Summary 'Trusted IPs are set, but the tenant has no Entra ID P1, which this feature needs.' -Fact $facts -Evidence $evidence -Fix (Get-CAInvLicenseFix -License 'Microsoft Entra ID P1')
        }
        $what = @(
            if ($ranges -gt 0) { "requests from $(Format-CAInvCount $ranges 'trusted IP range')" }
            if ($federated) { 'federated users on the intranet' }
        ) -join ' and for '
        $fix = Format-CAInvFix -Goal 'move the trusted networks to named locations in Conditional Access.' -Steps @(
            'Go to **Entra ID** > **Conditional Access** > **Named locations** and create the networks that a policy needs, marked as trusted.'
            'Change the policies that use **MFA Trusted IPs** to these locations.'
            'Go to **Entra ID** > **Users** > **Per-user MFA** > **Service settings**.'
            'Under **Trusted IPs**, clear the ranges and the box for federated users, and save.'
        ) -WatchOut @(
            'Policies with **All trusted locations** no longer trust these addresses or the intranet claim of AD FS, so first create named locations with the public addresses of these networks.'
            'A named location does not count for legacy per-user MFA (`MP.CA.Inv.Foundation-04`): those accounts get MFA on these networks. Move them to Conditional Access first.'
        ) -Link ([ordered]@{ 'Network assignment' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-assignment-network' })
        Complete-CAInvTest -Passed $false -Summary "The MFA service settings skip MFA for $what." -Fact $facts -Expected 'No trusted IP range, and the option for federated users is off.' -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "The MFA trusted IPs could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
