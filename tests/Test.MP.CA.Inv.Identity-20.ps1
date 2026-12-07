function Test-MpCAInvIdentity20 {
    [MaesterTest(Id='MP.CA.Inv.Identity-20',Title='Guests against a device-requiring CA policy with no trust or exclusion',Product='entra',Feature='conditional-access',Area='external-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/external-id/b2b-fundamentals',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $guests = @(Read-CAInvIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'Your tenant has no guests, so this check does not apply.' }
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $exposed = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            if (@(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @()) -notcontains 'All') { continue }
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $strength = [bool](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            $operator = Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            if ($controls -notcontains 'compliantDevice' -or ($operator -eq 'OR' -and ($controls.Count + [int]$strength) -gt 1)) { continue }
            $exclude = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())
            $types = [string](Get-CAInvProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')
            if ($exclude -contains 'GuestsOrExternalUsers' -or (-not [string]::IsNullOrWhiteSpace($types) -and $types -ne 'none')) { continue }
            $policy
        })
        if ($exposed.Count -eq 0) { return Complete-CAInvTest -Passed $true -Summary "Among your $(Format-CAInvCount $policies.Count 'policy' 'policies'), none requires a compliant device for all users without excluding guests." }
        $rows = @($exposed | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Problem = 'Requires a compliant device for all users, guests are not excluded' } })
        $expected = 'Guests are excluded from the compliant-device requirement, or the home tenants of your guests are trusted for device claims in the cross-tenant access settings.'
        $partners = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
        $trusting = @($partners | Where-Object {
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $_ -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        })
        $policyText = "$(Format-CAInvCount $exposed.Count 'enabled policy' 'enabled policies') $(if ($exposed.Count -eq 1) { 'requires' } else { 'require' }) a compliant device for all users without excluding guests."
        if ($trusting.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "$policyText Some partner organizations are trusted for MFA or device claims, but that may not cover every guest's home tenant." -Table $rows -Expected $expected -AffectedObjects $exposed -AffectedObjectType ConditionalAccess -Evidence $exposed
        }
        $default = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)
        if ($default.Count -ne 1) { throw 'Cross-tenant default trust unavailable.' }
        $defaultTrust = (Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CAInvProperty -InputObject $default[0] -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        if ($defaultTrust) { return Complete-CAInvTest -Investigate -Summary "$policyText No partner is trusted individually, but your default settings accept MFA or device claims from other tenants. Confirm this works for each guest's home tenant." -Table $rows -Expected $expected -AffectedObjects $exposed -AffectedObjectType ConditionalAccess -Evidence $exposed }
        Complete-CAInvTest -Passed $false -Summary "$policyText No partner or default setting accepts MFA or device claims from other tenants, so guests cannot sign in." -Table $rows -Expected $expected -AffectedObjects $exposed -AffectedObjectType ConditionalAccess -Evidence $exposed
    }
    catch { Complete-CAInvTest -Investigate -Summary "Guest device-policy exposure could not be assessed: $($_.Exception.Message)" }
}
