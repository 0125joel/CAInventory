For a federated domain, federatedIdpMfaBehavior determines whether Entra trusts the MFA claim from the federation partner or enforces its own verification. If it was never set, Entra still honors the older `SupportsMfa` setting, and if that is not set either, Entra accepts the partner's MFA claim: the MFA requirement in your Conditional Access policy is then, in practice, fulfilled by an external party, and that is rarely a deliberate choice. The check reads the setting per federated domain. If the tenant has no federated domains, the question does not apply.

**Review question:** Do you trust the MFA claim this federated domain delivers?

**How to read the result**
- **Passed:** There are no federated domains, or every federation configuration has `federatedIdpMfaBehavior` set to `rejectMfaByFederatedIdp`. The result lists each federated domain with its behavior in plain words.
- **Investigate:** No domains were returned, or a federated domain has another or unrecognized behavior.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `domains` and `domains/{id}/federationConfiguration`; optional setting `CAInventory.TenantId`.

**Not proven:** This is not a full CA policy assessment. Microsoft Graph does not return `SupportsMfa`, so when `federatedIdpMfaBehavior` is empty the effective behavior cannot be read here; check it with `Get-EntraDomainFederationSettings`.

<!--- Results --->
%TestResult%
