Reads the PIM role policy (end-user activation rules) of each role Microsoft names for phishing-resistant MFA (config/admin-roles.json; Global Administrator when none of those roles resolves) and checks whether MFA or an authentication context, and a justification, are required when activating. An authentication context only counts when an enabled Conditional Access policy targets it, requires MFA or an authentication strength, and excludes none of the role's eligible users. Gap if a role has neither, or has no justification requirement. Microsoft Learn describes a backup: when no Conditional Access policy in the tenant targets the authentication context set in PIM, Entra requires plain MFA on activation, solely to cover a configuration mistake. That backup does not apply when the policy is off, report-only, or excludes an eligible user. Without these requirements, a compromised account can activate a privileged role with no extra verification.

**How to read the result**
- **Passed:** The table shows, per role, whether MFA, an authentication context and a justification are required. Every assessed recommended privileged role requires MFA, or an authentication context enforced by an enabled CA policy, and a justification on PIM activation.
- **Investigate:** Every readable role policy is fine but some role policies could not be read, or the eligible users of a role could not be read to check the exclusions of the enforcing CA policy, or the licenses, role definitions or CA policies cannot be read.
- **Skipped:** No Entra ID P2 or Governance, or no role policy could be read at all.
- **Failed:** A role requires neither MFA nor an enforced authentication context, or requires no justification. The authentication context column tells the cases apart:
  - no Conditional Access policy targets the context: no policy enforces what PIM is set to require; Entra falls back to plain MFA only as a safety net for that configuration mistake;
  - every policy that targets the context is off or report-only, or none requires MFA or an authentication strength: no safety net, so activation needs no MFA unless the PIM MFA rule is on;
  - an enabled policy enforces the context but excludes eligible users of the role (excluded users, excluded groups including nested members, or an excluded role that is this role): failed for that role, with the excluded eligible users named.

**Needs:** Graph `subscribedSkus`, directory role definitions, `identity/conditionalAccess/policies`, `policies/roleManagementPolicyAssignments` with rules (Read-CAInvGraph); when an enforcing policy has exclusions, `roleManagement/directory/roleEligibilityScheduleInstances` filtered on the role and `groups/{id}/transitiveMembers` for eligible and excluded groups; the admin-roles and sku-license-map config lists. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** That the CA policy behind the authentication context includes the activating users; the check verifies the policy is enabled, requires MFA or an authentication strength, and excludes none of the eligible users. Exclusions through guest or external user types, or through another role the user holds, are not checked. A user excluded from one enforcing policy but covered by another counts as protected.

<!--- Results --->
%TestResult%
