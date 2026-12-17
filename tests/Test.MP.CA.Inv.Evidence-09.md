Checks the Conditional Access side of Microsoft's recommended risk policies: a user risk policy that requires risk remediation (or a password change) at high user risk, and a sign-in risk policy that requires MFA or an authentication strength (or blocks) at high sign-in risk, kept as two separate policies. Microsoft retires the legacy Identity Protection risk policies as of 1 October 2026, so Conditional Access is the only place left for them. The configuration is readable without a P2 license.

**How to read the result**
- **Passed:** an enabled policy has user risk level `high` and requires risk remediation or a password change, an enabled policy has sign-in risk level `high` and requires MFA, an authentication strength or a block, and no enabled policy combines both risk conditions.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** one of those parts is missing. The summary says which. Report-only and disabled policies do not count, and an OR grant that offers another control next to MFA or remediation does not count.

**Needs:** Graph (`identity/conditionalAccess/policies`); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** which users and applications the policies cover, exclusions, and whether the policy also sets sign-in frequency to every time. The sign-in policy is accepted at `high` only; Microsoft recommends `medium` and `high`. Without Entra ID P2 the risk conditions do not fire, so a passing result there protects nothing. A user risk policy that blocks instead of remediating is not counted.

<!--- Results --->
%TestResult%
