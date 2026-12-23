For a federated domain, federatedIdpMfaBehavior determines whether Entra trusts the MFA claim from the federation partner or enforces its own verification. If it was never set, Entra still honors the older `SupportsMfa` setting, and if that is not set either, Entra accepts the partner's MFA claim: the MFA requirement in your Conditional Access policy is then, in practice, fulfilled by an external party, and that is rarely a deliberate choice. The check reads the setting per federated domain. If the tenant has no federated domains, the question does not apply.

**How to read the result**
- **Passed:** There are no federated domains, or every federation configuration has `federatedIdpMfaBehavior` set to `rejectMfaByFederatedIdp`, or every domain that does not reject partner MFA is accepted. The result lists each federated domain with its behavior in plain words.
- **Failed:** A federated domain has another or unrecognized behavior and is not accepted. When one domain cannot be read, the others are still judged and the result says so.
- **Skipped:** No domains were returned, or federation data could not be read.

**Source:** Microsoft Learn, Migrate from federation to cloud authentication: rejecting partner MFA is "highly recommended unless you perform MFA for your federated users using a third party MFA provider". If a third-party provider does MFA for these users, accept the domain with `MP.CA.Inv.Auth-18|domain.example=yyyy-MM-dd` in `CAInventory.AcceptedFindings`; it is valid for 365 days and the domain stays in the table as accepted.

**Needs:** Graph `domains` and `domains/{id}/federationConfiguration`; optional setting `CAInventory.TenantId`.

**Not proven:** This is not a full CA policy assessment. Microsoft Graph does not return `SupportsMfa`, so when `federatedIdpMfaBehavior` is empty the effective behavior cannot be read here; check it with `Get-EntraDomainFederationSettings`.

## How to fix

First find out who does MFA for the users of the domain in the table.

- **Entra ID should do MFA:** set `federatedIdpMfaBehavior` to `rejectMfaByFederatedIdp` on the federation configuration of the domain, with `Update-MgDomainFederationConfiguration`. Check first that these users have a method in Entra ID, because from then on they have to use it.
- **An MFA provider behind the federation does it, and that is what you want:** accept the domain, see below.
- **Federation is no longer needed:** move the domain to cloud authentication.

**You checked an item and it is as intended:** record it in `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Auth-18|<domain>=yyyy-MM-dd`. It is valid for 365 days.

See [Migrate from federation to cloud authentication](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/migrate-from-federation-to-cloud-authentication).

<!--- Results --->
%TestResult%
