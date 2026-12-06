function Test-MpCAInvAuth18 {
    [MaesterTest(Id='MP.CA.Inv.Auth-18',Title='Federation behavior at MFA',Product='entra',Feature='hybrid-identity',Area='authentication',ResourceType='Domain',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/graph/api/resources/internaldomainfederation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $domains = @(Read-CAInvGraph -Uri 'domains?$select=id,authenticationType,isVerified')
        if ($domains.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Summary 'No domains were returned; federation applicability could not be established.'
        }
        $federated = @($domains | Where-Object { $_.authenticationType -eq 'Federated' })
        if ($federated.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No federated domains were found; federation behavior at MFA does not apply.' -Evidence $domains
        }
        $evidence = foreach ($domain in $federated) {
            if (-not $domain.id) { throw 'A federated domain has no ID.' }
            $id = [uri]::EscapeDataString([string]$domain.id)
            $configs = @(Read-CAInvGraph -Uri "domains/$id/federationConfiguration")
            if ($configs.Count -eq 0) { throw "No federation configuration was returned for $id." }
            foreach ($config in $configs) {
                [pscustomobject]@{
                    Domain = $domain.id
                    Behavior = Get-CAInvProperty $config 'federatedIdpMfaBehavior' ''
                }
            }
        }
        $review = @($evidence | Where-Object { $_.Behavior -ne 'rejectMfaByFederatedIdp' })
        if ($review.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Review federation partner MFA trust or unrecognized behavior for the listed domains.' -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'The observed federation configurations reject partner MFA claims. This is not a full CA policy assessment.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Federation behavior could not be assessed: $($_.Exception.Message)" }
}
