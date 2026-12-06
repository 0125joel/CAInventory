function Test-MpCAInvFoundation02 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-02',Title='Tenant basics and domains',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $organizations = @(Read-CAInvGraph -Uri 'organization?$select=id,displayName,verifiedDomains,tenantType,createdDateTime' -ApiVersion v1.0)
        if ($organizations.Count -ne 1) { throw 'Expected one tenant organization.' }
        Complete-CAInvTest -Passed $true -Summary 'Tenant and verified domains inventoried only; federation and emergency-access design still require review.' -Evidence $organizations
    }
    catch { Complete-CAInvTest -Investigate -Summary "Tenant inventory unavailable: $($_.Exception.Message)" }
}
