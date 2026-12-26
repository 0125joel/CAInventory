function Test-MpCAInvAuth18 {
    [MaesterTest(Id='MP.CA.Inv.Auth-18',Title='Federation behavior at MFA',Product='entra',Feature='hybrid-identity',Area='authentication',ResourceType='Domain',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/graph/api/resources/internaldomainfederation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $permission = 'Domain.Read.All', 'Domain-InternalFederation.Read.All'
    try {
        $domains = @(Read-CAInvGraph -Uri 'domains?$select=id,authenticationType,isVerified')
        if ($domains.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No domains returned' -Summary 'No domains were returned, so it is unclear whether federation applies.' -Fix (Get-CAInvReadFix -Permission $permission)
        }
        $federated = @($domains | Where-Object { $_.authenticationType -eq 'Federated' })
        if ($federated.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No domain is federated' -Summary 'No domain uses federation, so there is no federation partner whose MFA claim could be trusted.' -Evidence $domains -Fix 'Nothing to fix.'
        }
        $accepted = Get-CAInvAcceptedFinding -Id 'MP.CA.Inv.Auth-18'
        $unread = [System.Collections.Generic.List[string]]::new()
        $raw = [System.Collections.Generic.List[object]]::new()
        $evidence = @(foreach ($domain in $federated) {
            try {
                if (-not $domain.id) { throw 'A federated domain has no ID.' }
                $id = [uri]::EscapeDataString([string]$domain.id)
                $configs = @(Read-CAInvGraph -Uri "domains/$id/federationConfiguration")
                if ($configs.Count -eq 0) { throw "No federation configuration was returned for $id." }
                foreach ($config in $configs) {
                    # The signing certificates are long blobs that decide nothing.
                    $raw.Add([pscustomobject]@{ domain = $domain.id; configuration = ($config | Select-Object * -ExcludeProperty signingCertificate, nextSigningCertificate) })
                    [pscustomobject]@{ Domain = $domain.id; Id = [string](Get-CAInvProperty $config 'id' ''); Behavior = Get-CAInvProperty $config 'federatedIdpMfaBehavior' '' }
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
        $all = @([pscustomobject]@{ domains = $domains; federationConfigurations = $raw.ToArray() })
        $facts = [ordered]@{}
        if ($unread.Count -gt 0) { $facts['Not read'] = ([string](Format-CAInvUnreadNote -Reasons $unread -Singular 'federated domain')).Trim() }
        if ($accepted.Note) { $facts['Accepted entries'] = ([string]$accepted.Note).Trim() }
        if ($open.Count -gt 0) {
            $first = @($evidence | Where-Object { $_.Domain -in @($open.Domain) -and ([string]$_.Behavior) -ne 'rejectMfaByFederatedIdp' })[0]
            $command = 'Update-MgDomainFederationConfiguration -DomainId {0} -InternalDomainFederationId {1} -FederatedIdpMfaBehavior rejectMfaByFederatedIdp' -f $first.Domain, $first.Id
            $fix = Format-CAInvFix -Goal "let Entra ID do MFA for $(Format-CAInvFixName @($open | ForEach-Object Domain))." -Steps @(
                'First find out who does MFA for the users of the domain, and check that they have a method in Entra ID.'
                "If Entra ID should do MFA, run ``Connect-MgGraph -Scopes Domain-InternalFederation.ReadWrite.All`` and then this for each domain, with its own id from the raw data: ``$command``"
                if (@($open | Where-Object { $_.'MFA from the federation partner' -eq 'Not set' }).Count -gt 0) { 'The behavior is not set, so also look at `SupportsMfa` with `Get-EntraDomainFederationSettings`.' }
                'If the federation partner does the MFA and you want that, set the behavior to `enforceMfaByFederatedIdp` (Microsoft recommends it for AD FS) and accept the domain: add `MP.CA.Inv.Auth-18|<domain>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`. It is valid for 365 days.'
                'If federation is no longer needed, move the domain to cloud authentication.'
                if ($unread.Count -gt 0) { "Not every domain was read. Give the account or app that runs Maester $(@($permission | ForEach-Object { '`{0}`' -f $_ }) -join ' and '), and run the test again." }
            ) -WatchOut 'After the change users must use a method in Entra ID. Register them first, or they cannot finish MFA.' -Link ([ordered]@{ 'Migrate from federation to cloud authentication' = 'https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/migrate-from-federation-to-cloud-authentication' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $open.Count 'federated domain') $(if ($open.Count -eq 1) { 'does' } else { 'do' }) not reject MFA from the federation partner, so MFA done elsewhere can meet your policies." -Table $rows -Fact $facts -Expected 'Each federated domain rejects partner MFA (federatedIdpMfaBehavior is rejectMfaByFederatedIdp), or is accepted in CAInventory.AcceptedFindings.' -Evidence $all -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($review.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $review.Count 'federated domain') $(if ($review.Count -eq 1) { 'does' } else { 'do' }) not reject partner MFA, and you accepted $(if ($review.Count -eq 1) { 'it' } else { 'each of them' })." -Table $rows -Fact $facts -Evidence $all -Fix 'Nothing to fix.'
        }
        $okRows = @($allRows | ForEach-Object { [pscustomobject]@{ Domain = $_.Domain; 'MFA from the federation partner' = $_.'MFA from the federation partner' } })
        Complete-CAInvTest -Passed $true -Summary "Every federated domain rejects MFA claims from its federation partner, so Entra does its own MFA." -Table $okRows -Fact $facts -Evidence $all -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Federation settings could not be read: $($_.Exception.Message)" -Expected 'The tenant domains and their federation configuration can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
