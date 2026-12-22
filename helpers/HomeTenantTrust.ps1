function Get-CAInvHomeTenantMfaTrust {
    <#
    .SYNOPSIS
    Per external user whether you trust the MFA of the home tenant, as a text for a table (a hashtable by user id).
    .DESCRIPTION
    The home tenant comes from a recent interactive sign-in (homeTenantId; Learn describes it on the beta page of signIn only, the
    v1.0 metadata has it too). A partner setting decides when it is set;
    a value that is null inherits the default setting (Learn, cross-tenant access settings API overview). Without a
    known home tenant only the default setting is given. A read error never throws: the text says what is not known,
    because this is context and never a verdict. The sign-in log is asked for at most 20 users.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string[]] $UserId)
    Write-CAInvTrace 'helper Get-CAInvHomeTenantMfaTrust'
    $result = @{}
    $default = $null
    $partners = @{}
    try {
        $settings = @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/default' -ApiVersion v1.0)
        if ($settings.Count -eq 1) { $default = Get-CAInvProperty -InputObject $settings[0] -Path 'inboundTrust.isMfaAccepted' -Default $null }
        foreach ($partner in @(Read-CAInvGraph -Uri 'policies/crossTenantAccessPolicy/partners' -ApiVersion v1.0)) {
            if ($partner.tenantId) { $partners[[string]$partner.tenantId] = Get-CAInvProperty -InputObject $partner -Path 'inboundTrust.isMfaAccepted' -Default $null }
        }
    }
    catch {
        if (-not (Test-CAInvReadError $_)) { throw }
        foreach ($id in $UserId) { $result[$id] = 'Not read' }
        return $result
    }
    $defaultText = if ($null -eq $default) { 'not known' } elseif ($default) { 'on' } else { 'off' }
    $asked = 0
    foreach ($id in $UserId) {
        $homeTenant = ''
        if ($asked -lt 20) {
            $asked++
            try {
                $signIn = @(Read-CAInvGraph -Uri 'auditLogs/signIns' -ApiVersion v1.0 -Filter "userId eq '$id'" -QueryParameters @{ '$top' = '1' } -FirstPage)[0]
                $homeTenant = [string](Get-CAInvProperty -InputObject $signIn -Path 'homeTenantId' -Default '')
                # The same tenant on both sides says nothing about where the account lives.
                if ($homeTenant -eq [string](Get-CAInvProperty -InputObject $signIn -Path 'resourceTenantId' -Default '')) { $homeTenant = '' }
            }
            catch { if (-not (Test-CAInvReadError $_)) { throw } }
        }
        $result[$id] = if (-not $homeTenant) { "Home tenant not known (default setting: $defaultText)" }
            # Learn, access token claims: the tenant id of every personal Microsoft account.
            elseif ($homeTenant -eq '9188040d-6c67-4c5b-b112-36a304b66dad') { 'Does not apply (Microsoft account)' }
            elseif ($null -ne $partners[$homeTenant]) { "$(if ($partners[$homeTenant]) { 'On' } else { 'Off' }) (partner setting)" }
            elseif ($null -ne $default) { "$(if ($default) { 'On' } else { 'Off' }) (default setting)" }
            else { 'Not known' }
    }
    $result
}
