function Test-MpCAInvFoundation02 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-02',Title='Tenant basics and domains',Product='entra',Feature='user-settings',Area='infrastructure',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $organizations = @(Read-CAInvGraph -Uri 'organization?$select=id,displayName,verifiedDomains,tenantType,createdDateTime' -ApiVersion v1.0)
        if ($organizations.Count -ne 1) { throw 'Expected one tenant organization.' }
        $domains = @($organizations[0].verifiedDomains)
        $rows = @($domains | Sort-Object { -not $_.isDefault }, name | ForEach-Object {
            [pscustomobject]@{ Domain = $_.name; Default = [bool]$_.isDefault; Initial = [bool]$_.isInitial; Type = $_.type }
        })
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "$($organizations[0].displayName) has $(Format-CAInvCount $domains.Count 'verified domain')." -Table $rows -Evidence $organizations -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Auth-18` judges MFA for federated domains and `MP.CA.Inv.Emergency-09` the domain of emergency accounts.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Tenant inventory unavailable: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All') }
}
