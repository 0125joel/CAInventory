Flags CA policies that use the 'approved client app' grant control. From June 30, 2026, this control and the policies containing it are read-only: they can no longer be created or changed, but can still be disabled or deleted. Existing policies keep enforcing as long as they stay enabled, so the effect is a freeze, not a silent loss of enforcement. The migration step Microsoft describes is the combination 'approved client app' OR 'app protection policy', and after that just 'app protection policy'.

**Review question:** Can this deprecated grant control be removed?

**How to read the result**
- **Passed:** no non-disabled policy uses the approved client app grant control.
- **Investigate:** at least one non-disabled policy uses it (review migration).
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** disabled policies are not checked.

<!--- Results --->
%TestResult%
