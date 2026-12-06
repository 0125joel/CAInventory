function Test-MpCaiIdentity20 {
    [MaesterTest(Id='MP.CAI.Identity-20',Title='Guests against a device-requiring CA policy with no trust or exclusion',Severity='High',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $guests = @(Read-CaiIdentityUser | Where-Object userType -eq Guest)
        if ($guests.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No guests in the successfully read population.' }
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $exposed = @(foreach ($policy in $policies) {
            if ($policy.state -ne 'enabled') { continue }
            if (@(Get-CaiProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @()) -notcontains 'All') { continue }
            $controls = @(Get-CaiProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $strength = [bool](Get-CaiProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            $operator = Get-CaiProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            if ($controls -notcontains 'compliantDevice' -or ($operator -eq 'OR' -and ($controls.Count + [int]$strength) -gt 1)) { continue }
            $exclude = @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeUsers' -Default @())
            $types = [string](Get-CaiProperty -InputObject $policy -Path 'conditions.users.excludeGuestsOrExternalUsers.guestOrExternalUserTypes' -Default '')
            if ($exclude -contains 'GuestsOrExternalUsers' -or (-not [string]::IsNullOrWhiteSpace($types) -and $types -ne 'none')) { continue }
            $policy
        })
        if ($exposed.Count -eq 0) { return Complete-CaiTest -Passed $true -Summary "No enabled all-users compliant-device requirement without an explicit guest-category exclusion was found among $($policies.Count) policies." }
        $partners = @(Read-CaiGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)
        $trusting = @($partners | Where-Object {
            (Get-CaiProperty -InputObject $_ -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CaiProperty -InputObject $_ -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CaiProperty -InputObject $_ -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        })
        if ($trusting.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary 'Guests face a compliant-device requirement without guest exclusion. Partner MFA/device trust exists, but does not establish device-trust coverage for every guest home tenant.' -Evidence $exposed
        }
        $default = @(Read-CaiGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)
        if ($default.Count -ne 1) { throw 'Cross-tenant default trust unavailable.' }
        $defaultTrust = (Get-CaiProperty -InputObject $default[0] -Path 'inboundTrust.isMfaAccepted' -Default $false) -eq $true -or
            (Get-CaiProperty -InputObject $default[0] -Path 'inboundTrust.isCompliantDeviceAccepted' -Default $false) -eq $true -or
            (Get-CaiProperty -InputObject $default[0] -Path 'inboundTrust.isHybridAzureADJoinedDeviceAccepted' -Default $false) -eq $true
        if ($defaultTrust) { return Complete-CaiTest -Investigate -Summary 'No explicit partner trust was found, but default inbound MFA/device trust exists. Confirm effective device trust and exclusions per guest; absence of explicit partners alone does not prove a gap.' -Evidence $exposed }
        Complete-CaiTest -Passed $false -Summary 'Guests face an enabled all-users compliant-device requirement without guest-category exclusion or any measured default/partner MFA/device trust. Configure appropriate device trust or guest exclusions.' -Evidence $exposed
    }
    catch { Complete-CaiTest -Investigate -Summary "Guest device-policy exposure could not be assessed: $($_.Exception.Message)" }
}
