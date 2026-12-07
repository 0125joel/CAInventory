Checks whether an enabled CA policy targets the user action 'Register security information' (`urn:user:registersecurityinfo`) for all users with a meaningful control: MFA or an authentication strength, a block (typically combined with a trusted-location exclusion), or a compliant or hybrid joined device. Without it, anyone who holds a stolen password can register their own MFA method on the account. Emergency-account exclusions are expected and ignored.

**Review question:** Who can add a sign-in method to an account, and from where?

**How to read the result**
- **Passed:** At least one enabled policy targets the register-security-information action for all users and requires MFA, an authentication strength, a compliant or hybrid joined device, or blocks. Device controls do not count as one alternative of an OR grant. When the protection rests only on a device control, the summary says so: Microsoft's template uses MFA or a trusted location, and users without a managed device need another way in.
- **Failed:** No enabled policy protects the action for all users. The table lists policies that cover only a subset of users or certain risk levels. Report-only and disabled policies do not count; when no enabled policy targets the action, the table lists the ones that target it but are not on.
- **Investigate:** The policies cannot be read.

Mind the Temporary Access Pass (Auth-03): a TAP satisfies an MFA requirement, so users without a method can bootstrap, but a block or a trusted-location-only design stops a TAP from being used elsewhere, and a TAP does not work for guests. Registration of Windows Hello for Business and macOS Platform SSO credentials falls under this policy from 6 July 2026.

**Needs:** Graph `identity/conditionalAccess/policies` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The Passed finding does not evaluate grant details or location exclusions. Locations, exclusions and group-based scope are not evaluated, so a trusted-location exemption that is too broad is not found. Combined registration must be enabled for the user action to apply. Users who register before any policy applies, and the legacy registration paths, are not covered.

<!--- Results --->
%TestResult%
