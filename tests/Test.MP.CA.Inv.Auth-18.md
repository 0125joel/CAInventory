For a federated domain, federatedIdpMfaBehavior determines whether Entra trusts the MFA claim from the federation partner or enforces its own verification. If nothing is set, Entra falls back to accepting it: the MFA requirement in your Conditional Access policy is then, in practice, fulfilled by an external party, and that is rarely a deliberate choice. The check reads the setting per federated domain. If the tenant has no federated domains, the question does not apply.

**Review question:** Do you trust the MFA claim this federated domain delivers?

**How to read the result**
- **Passed:** There are no federated domains, or every federation configuration has `federatedIdpMfaBehavior` set to `rejectMfaByFederatedIdp`.
- **Investigate:** No domains were returned, a federated domain has another or unrecognized behavior, or federation data could not be read.

**Needs:** Graph `domains` and `domains/{id}/federationConfiguration`; optional setting `CAInventory.TenantId`.

**Not proven:** This is not a full CA policy assessment.

<!--- Results --->
%TestResult%
