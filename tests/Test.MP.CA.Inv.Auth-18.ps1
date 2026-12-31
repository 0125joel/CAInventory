function Test-MpCAInvAuth18 {
    [MaesterTest(Id='MP.CA.Inv.Auth-18',Title='Federation behavior at MFA',Product='entra',Feature='hybrid-identity',Area='authentication',ResourceType='Domain',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/graph/api/resources/internaldomainfederation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $permission = 'Domain.Read.All', 'Domain-InternalFederation.Read.All'
    try {
        $domains = @(Read-CAInvGraph -Uri 'domains?$select=id,authenticationType,isVerified')
        if ($domains.Count -eq 0) {
            return Complete-CAInvTest -Investigate -Undecided -Summary 'No domains were returned, so it is unclear whether federation applies.' -Fix (Get-CAInvReadFix -Permission $permission)
        }
        $federated = @($domains | Where-Object { $_.authenticationType -eq 'Federated' })
        if ($federated.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'No domain uses federation, so there is no federation partner whose MFA claim could be trusted.' -Evidence $domains -Fix 'Nothing to fix.'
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
            [pscustomobject]@{ Domain = [string]$_.Domain; 'MFA from the federation partner' = $(if ($words.ContainsKey($key)) { $words[$key] } elseif ($key) { [string]$_.Behavior } else { 'Not set' }); Trusted = ($key -ne 'rejectmfabyfederatedidp'); Known = $words.ContainsKey($key) }
        })
        $review = @($allRows | Where-Object { $_.Trusted })
        $open = @($review | Where-Object { -not $accepted.Names.Contains($_.Domain) })
        # Failed only for a known setting that trusts the partner's MFA. An empty or unknown setting is a question, not a proof (Investigate).
        $openKnown = @($open | Where-Object { $_.Known })
        $uncertain = @($open | Where-Object { -not $_.Known })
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
        if ($openKnown.Count -gt 0) {
            $first = @($evidence | Where-Object { $_.Domain -in @($openKnown.Domain) -and ([string]$_.Behavior) -ne 'rejectMfaByFederatedIdp' })[0]
            $command = 'Update-MgDomainFederationConfiguration -DomainId {0} -InternalDomainFederationId {1} -FederatedIdpMfaBehavior rejectMfaByFederatedIdp' -f $first.Domain, $first.Id
            $fix = Format-CAInvFix -Goal "let Entra ID do MFA for $(Format-CAInvFixName @($openKnown | ForEach-Object Domain))." -Steps @(
                'First find out who does MFA for the users of the domain, and check that they have a method in Entra ID.'
                "If Entra ID should do MFA, run ``Connect-MgGraph -Scopes Domain-InternalFederation.ReadWrite.All`` and then this for each domain, with its own id from the raw data: ``$command``"
                'If the federation partner does the MFA and you want that, set the behavior to `enforceMfaByFederatedIdp` (Microsoft recommends it for AD FS) and accept the domain: add `MP.CA.Inv.Auth-18|<domain>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`. It is valid for 365 days.'
                'If federation is no longer needed, move the domain to cloud authentication.'
                if ($unread.Count -gt 0) { "Not every domain was read. Give the account or app that runs Maester $(@($permission | ForEach-Object { '`{0}`' -f $_ }) -join ' and '), and run the test again." }
            ) -WatchOut 'After the change users must use a method in Entra ID. Register them first, or they cannot finish MFA.' -Link ([ordered]@{ 'Migrate from federation to cloud authentication' = 'https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/migrate-from-federation-to-cloud-authentication' })
            return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $openKnown.Count 'federated domain') $(if ($openKnown.Count -eq 1) { 'does' } else { 'do' }) not reject MFA from the federation partner, so MFA done elsewhere can meet your policies." -Table $rows -Fact $facts -Expected 'Each federated domain rejects partner MFA (federatedIdpMfaBehavior is rejectMfaByFederatedIdp), or is accepted in CAInventory.AcceptedFindings.' -Evidence $all -Fix $fix
        }
        if ($unread.Count -gt 0) { throw $unread[0] }
        if ($uncertain.Count -gt 0) {
            $firstUncertain = @($evidence | Where-Object { $_.Domain -in @($uncertain.Domain) })[0]
            $steps = @(
                'First find out who does MFA for the users of the domain, and check that they have a method in Entra ID.'
                'Look at the federation settings with `Get-EntraDomainFederationSettings`, including `SupportsMfa`, to see what the domain does.'
                "If Entra ID should do MFA, run ``Connect-MgGraph -Scopes Domain-InternalFederation.ReadWrite.All`` and then ``Update-MgDomainFederationConfiguration -DomainId $($firstUncertain.Domain) -InternalDomainFederationId $($firstUncertain.Id) -FederatedIdpMfaBehavior rejectMfaByFederatedIdp`` for each domain in the table."
                'If the partner does the MFA and you want that, accept the domain once you know its setting: add `MP.CA.Inv.Auth-18|<domain>=yyyy-MM-dd` to `CAInventory.AcceptedFindings`.'
                'If federation is no longer needed, move the domain to cloud authentication.'
            )
            $fix = Format-CAInvFix -Goal "find out how the federation partner does MFA for $(Format-CAInvFixName @($uncertain | ForEach-Object Domain))." -Steps $steps -Link ([ordered]@{ 'Migrate from federation to cloud authentication' = 'https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/migrate-from-federation-to-cloud-authentication' })
            return Complete-CAInvTest -Investigate -Undecided -Summary "For $(Format-CAInvCount $uncertain.Count 'federated domain') the setting is empty or not known, and an older setting that Graph does not return can decide." -Table $rows -Fact $facts -Expected 'Each federated domain rejects partner MFA, or its setting is known and accepted in CAInventory.AcceptedFindings.' -Evidence $all -Fix $fix
        }
        if ($review.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $review.Count 'federated domain') $(if ($review.Count -eq 1) { 'does' } else { 'do' }) not reject partner MFA, and you accepted $(if ($review.Count -eq 1) { 'it' } else { 'each of them' })." -Table $rows -Fact $facts -Evidence $all -Fix 'Nothing to fix.'
        }
        $okRows = @($allRows | ForEach-Object { [pscustomobject]@{ Domain = $_.Domain; 'MFA from the federation partner' = $_.'MFA from the federation partner' } })
        Complete-CAInvTest -Passed $true -Summary "Every federated domain rejects MFA claims from its federation partner, so Entra does its own MFA." -Table $okRows -Fact $facts -Evidence $all -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Federation settings could not be read: $($_.Exception.Message)" -Expected 'The tenant domains and their federation configuration can be read.' -Fix (Get-CAInvReadFix -Permission $permission) }
}
