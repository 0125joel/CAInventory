Reads the PIM role policy (end-user activation rules) of each role Microsoft names for phishing-resistant MFA (config/admin-roles.json; Global Administrator when none of those roles resolves) and checks whether MFA or an authentication context, and a justification, are required when activating. Gap if a role has neither MFA nor an authentication context. An authentication context needs a Conditional Access policy behind it, so that case is Review required. Without these requirements, a compromised account can activate a privileged role with no extra verification.

**How to read the result**
- **Passed:** Every assessed recommended privileged role requires MFA and justification on PIM activation.
- **Investigate:** Activation relies on an authentication context only, justification is missing, a role policy is unreadable, no policy could be read, or the licenses or role definitions cannot be read. Skipped without Entra ID P2 or Governance.
- **Failed:** A role requires neither MFA nor an authentication context on activation.

**Needs:** Graph `subscribedSkus`, directory role definitions, `policies/roleManagementPolicyAssignments` with rules (Read-CaiGraph); the admin-roles and sku-license-map config lists. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Authentication-context enforcement behind context-only activations.

<!--- Results --->
%TestResult%
