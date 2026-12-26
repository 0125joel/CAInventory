# Auth-18: Federation behavior at MFA

For a federated domain, federatedIdpMfaBehavior determines whether Entra trusts the MFA claim from the federation partner or enforces its own verification. If it was never set, Entra still honors the older `SupportsMfa` setting, and if that is not set either, Entra accepts the partner's MFA claim: the MFA requirement in your Conditional Access policy is then, in practice, fulfilled by an external party, and that is rarely a deliberate choice. The check reads the setting per federated domain. If the tenant has no federated domains, the question does not apply.

**How to read the result**
- **Passed:** Every federation configuration has `federatedIdpMfaBehavior` set to `rejectMfaByFederatedIdp`, or every domain that does not reject partner MFA is accepted. The table lists each federated domain with its behavior in plain words.
- **Failed:** A federated domain has another or unrecognized behavior and is not accepted. When one domain cannot be read, the others are still judged and the finding says so.
- **Skipped:** No domains were returned, federation data could not be read, or no domain is federated (V9, 26 December 2026).

**Source:** Microsoft Learn, Migrate from federation to cloud authentication: rejecting partner MFA is "highly recommended unless you perform MFA for your federated users using a third party MFA provider". If the federation partner does the MFA for these users, Microsoft recommends `enforceMfaByFederatedIdp` for AD FS (Learn, Secure resources with Microsoft Entra multifactor authentication and AD FS). Then accept the domain with `MP.CA.Inv.Auth-18|domain.example=yyyy-MM-dd` in `CAInventory.AcceptedFindings`; it is valid for 365 days and the domain stays in the table as accepted.

**Needs:** Graph `domains` and `domains/{id}/federationConfiguration` (permissions `Domain.Read.All` and `Domain-InternalFederation.Read.All`); optional setting `CAInventory.TenantId`.

**Not proven:** This is not a full CA policy assessment. Microsoft Graph does not return `SupportsMfa`, so when `federatedIdpMfaBehavior` is empty the effective behavior cannot be read here; check it with `Get-EntraDomainFederationSettings`.
