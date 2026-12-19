function Test-MpCAInvAuth18 {
    [MaesterTest(Id='MP.CA.Inv.Auth-18',Title='Federation behavior at MFA',Product='entra',Feature='hybrid-identity',Area='authentication',ResourceType='Domain',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/graph/api/resources/internaldomainfederation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $domains = @(Read-CAInvGraph -Uri 'domains?$select=id,authenticationType,isVerified')
        if ($domains.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No domains returned' -Summary 'No domains were returned, so it is unclear whether federation applies.'
        }
        $federated = @($domains | Where-Object { $_.authenticationType -eq 'Federated' })
        if ($federated.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No domain uses federation, so there is no federation partner whose MFA claim could be trusted.' -Evidence $domains
        }
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Auth-18'
        $unread = [System.Collections.Generic.List[string]]::new()
        $evidence = @(foreach ($domain in $federated) {
            try {
                if (-not $domain.id) { throw 'A federated domain has no ID.' }
                $id = [uri]::EscapeDataString([string]$domain.id)
                $configs = @(Read-CAInvGraph -Uri "domains/$id/federationConfiguration")
                if ($configs.Count -eq 0) { throw "No federation configuration was returned for $id." }
                foreach ($config in $configs) {
                    [pscustomobject]@{ Domain = $domain.id; Behavior = Get-CAInvProperty $config 'federatedIdpMfaBehavior' '' }
                }
            }
            catch {
                if (-not (Test-CAInvReadError $_)) { throw }
                $unread.Add($_.Exception.Message)
            }
        })
        $words = @{
            rejectmfabyfederatedidp = 'Entra always does its own MFA'
            acceptifmfadonebyfederatedidp = 'Accepts MFA done by the federation partner'
            enforcemfabyfederatedidp = 'Accepts partner MFA; sends the user to the partner for MFA when none was done'
        }
        $allRows = @($evidence | ForEach-Object {
            $key = ([string]$_.Behavior).ToLowerInvariant()
            [pscustomobject]@{ Domain = [string]$_.Domain; 'MFA from the federation partner' = $(if ($words.ContainsKey($key)) { $words[$key] } elseif ($key) { [string]$_.Behavior } else { 'Not set' }); Trusted = ($key -ne 'rejectmfabyfederatedidp') }
        })
        $review = @($allRows | Where-Object { $_.Trusted })
        $open = @($review | Where-Object { -not $accepted.Names.Contains($_.Domain) })
        $anyAccepted = $open.Count -lt $review.Count
        $rows = @($review | ForEach-Object {
            $row = [ordered]@{ Domain = $_.Domain; 'MFA from the federation partner' = $_.'MFA from the federation partner' }
            if ($anyAccepted) { $row['Accepted'] = if ($accepted.Names.Contains($_.Domain)) { 'Yes' } else { 'No' } }
            [pscustomobject]$row
        })
        if ($open.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $open.Count 'federated domain') $(if ($open.Count -eq 1) { 'does' } else { 'do' }) not reject MFA claims from the federation partner, so Entra can treat MFA done elsewhere as meeting your Conditional Access policy.$(Format-CAInvUnreadNote -Reasons $unread -Singular 'federated domain')$($accepted.Note)" -Table $rows -Expected 'Each federated domain rejects partner MFA claims (federatedIdpMfaBehavior is rejectMfaByFederatedIdp), so Entra does its own MFA. If a third-party provider does MFA for these users, accept the domain in CAInventory.AcceptedFindings.' -Evidence $evidence
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($review.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $review.Count 'federated domain') $(if ($review.Count -eq 1) { 'does' } else { 'do' }) not reject MFA claims from the federation partner, and you accepted $(if ($review.Count -eq 1) { 'it' } else { 'each of them' }) in CAInventory.AcceptedFindings.$($accepted.Note)" -Table $rows -Evidence $evidence
        }
        $okRows = @($allRows | ForEach-Object { [pscustomobject]@{ Domain = $_.Domain; 'MFA from the federation partner' = $_.'MFA from the federation partner' } })
        Complete-CAInvTest -Passed $true -Summary "Every federated domain rejects MFA claims from its federation partner, so Entra does its own MFA." -Table $okRows -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Federation settings could not be read: $($_.Exception.Message)" -Expected 'The tenant domains and their federation configuration can be read.' }
}
