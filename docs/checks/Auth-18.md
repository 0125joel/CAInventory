# Auth-18: Federation behavior at MFA

For a federated domain, federatedIdpMfaBehavior determines whether Entra trusts the MFA claim from the federation partner or enforces its own verification. If it was never set, Entra still honors the older `SupportsMfa` setting, and if that is not set either, Entra accepts the partner's MFA claim: the MFA requirement in your Conditional Access policy is then, in practice, fulfilled by an external party, and that is rarely a deliberate choice. The check reads the setting per federated domain. If the tenant has no federated domains, the question does not apply.

**How to read the result**
- **Passed:** Every federated domain rejects partner MFA claims (`rejectMfaByFederatedIdp`), or accepts them and is accepted in `CAInventory.AcceptedFindings`. The table lists each federated domain with its behavior in plain words. Also when no domain is federated (V9, 26 December 2026).
- **Failed:** A federated domain has `acceptIfMfaDoneByFederatedIdp` or `enforceMfaByFederatedIdp` and is not accepted. When one domain cannot be read, the others are still judged and the finding says so.
- **Investigate:** Federation data could not be read, or no domain was returned. Also when a federated domain has an empty or unknown behavior and is not accepted: an older setting that Graph does not return can decide. The table shows it.

**Source:** Microsoft Learn, Migrate from federation to cloud authentication: rejecting partner MFA is "highly recommended unless you perform MFA for your federated users using a third party MFA provider". If the federation partner does the MFA for these users, Microsoft recommends `enforceMfaByFederatedIdp` for AD FS (Learn, Secure resources with Microsoft Entra multifactor authentication and AD FS). Then accept the domain with `MP.CA.Inv.Auth-18|domain.example=yyyy-MM-dd` in `CAInventory.AcceptedFindings`; it is valid for 365 days and the domain stays in the table as accepted.

**Needs:** Graph `domains` and `domains/{id}/federationConfiguration` (permissions `Domain.Read.All` and `Domain-InternalFederation.Read.All`); optional setting `CAInventory.TenantId`.

**Not proven:** This is not a full CA policy assessment. Microsoft Graph does not return `SupportsMfa`, so when `federatedIdpMfaBehavior` is empty the effective behavior cannot be read here; check it with `Get-EntraDomainFederationSettings`.
