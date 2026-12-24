# Condition-08: No policy depends on 'approved client app'

Flags CA policies that use the 'approved client app' grant control. Since June 30, 2026, this control and the policies containing it are read-only: they can no longer be created or changed, but can still be disabled or deleted. Existing policies keep enforcing as long as they stay enabled, so the effect is a freeze, not a silent loss of enforcement. The migration step Microsoft describes is the combination 'approved client app' OR 'app protection policy', and after that just 'app protection policy'.

**How to read the result**
- **Passed:** no policy that is on or in report-only uses this control, or every one that does also accepts an app protection policy (OR), which is the migration step Microsoft asks for.
- **Failed:** a policy that is on or in report-only uses it without that alternative. It still works, but can no longer be edited.
- **Skipped:** The policies could not be read.
- **Investigate:** a policy with this control has a state that this pack does not know, and no other policy is a gap.

**Needs:** Graph `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** disabled policies are not checked.
