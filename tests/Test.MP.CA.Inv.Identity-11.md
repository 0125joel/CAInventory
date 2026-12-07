Reads the PIM role policy (end-user activation rules) of each role Microsoft names for phishing-resistant MFA (config/admin-roles.json; Global Administrator when none of those roles resolves) and checks whether MFA or an authentication context, and a justification, are required when activating. An authentication context only counts when an enabled Conditional Access policy targets it and requires MFA or an authentication strength. Gap if a role has neither, or has no justification requirement. Without these requirements, a compromised account can activate a privileged role with no extra verification.

**How to read the result**
- **Passed:** The table shows, per role, whether MFA, an authentication context and a justification are required. Every assessed recommended privileged role requires MFA, or an authentication context enforced by an enabled CA policy, and a justification on PIM activation.
- **Investigate:** Every readable role policy is fine but some role policies could not be read, or the licenses, role definitions or CA policies cannot be read.
- **Skipped:** No Entra ID P2 or Governance, or no role policy could be read at all.
- **Failed:** A role requires neither MFA nor an enforced authentication context, or requires no justification.

**Needs:** Graph `subscribedSkus`, directory role definitions, `identity/conditionalAccess/policies`, `policies/roleManagementPolicyAssignments` with rules (Read-CAInvGraph); the admin-roles and sku-license-map config lists. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That the CA policy behind the authentication context targets the activating users; the check verifies the policy is enabled and requires MFA or an authentication strength.

<!--- Results --->
%TestResult%
