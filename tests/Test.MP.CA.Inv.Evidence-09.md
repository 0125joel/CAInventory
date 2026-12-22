Checks the Conditional Access side of Microsoft's recommended risk policies: a user risk policy that requires risk remediation (or a password change) at high user risk, and a sign-in risk policy that requires MFA or an authentication strength (or blocks) at high sign-in risk, kept as two separate policies. Microsoft retires the legacy Identity Protection risk policies as of 1 October 2026, so Conditional Access is the only place left for them. Risk-based policies require Entra ID P2.

**How to read the result**
- **Passed:** an enabled policy has user risk level `high` and requires risk remediation or a password change, an enabled policy has sign-in risk level `high` and requires MFA, an authentication strength or a block, no enabled policy combines both risk conditions, and the user risk policies together with the sign-in risk policies include every enabled user. Emergency accounts and Directory Synchronization Accounts may be left out. External users (B2B guests and B2B members) are left out of the coverage, because Microsoft advises excluding them from risk policies: their user risk cannot be remediated in your tenant.
- **Skipped:** Entra ID P2 is not detected; `Foundation-01` fails when a policy uses risk without it. Also when the licenses or the policies cannot be read, a user, group or role of the risk policies cannot be read, or no enabled user was read.
- **Failed:** one of those parts is missing, or a user is not included by any qualifying policy. The summary says which. Report-only and disabled policies do not count, and an OR grant that offers another control next to MFA or remediation does not count.

**Needs:** Graph (`subscribedSkus`, `identity/conditionalAccess/policies`, `users`, the members of the groups and the holders of the roles that the risk policies include or exclude); optionally `CAInventory.TenantId`; the emergency accounts `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn`. No Log Analytics or ARM.

**Not proven:** the applications the policies cover and their application exclusions, and whether the policy also sets sign-in frequency to every time. The sign-in policy is accepted at `high` only; Microsoft recommends `medium` and `high`. Whether every covered user has an Entra ID P2 license is not checked. A user risk policy that blocks instead of remediating is not counted. Also not proven: whether external users are protected by risk policies in their home tenant.

<!--- Results --->
%TestResult%
