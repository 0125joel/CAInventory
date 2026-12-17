The Conditional Access control 'Require app protection policy' only works together with app protection policy from Intune. If that policy doesn't exist, or is assigned to nobody, no user can satisfy the control and everyone it applies to gets blocked. In the portal, an unassigned policy looks like it's handled. The check reads the iOS and Android policies separately, since only there does it show whether a policy is actually assigned.

**Review question:** Is there app protection policy for everyone it applies to?

**How to read the result**
- **Passed:** the table lists each iOS and Android app protection policy with its assignment and deployed apps. No unassigned policy or assigned policy without deployed apps exists, and no non-disabled CA policy requiring app protection lacks an assigned, populated protection.
- **Failed:** such a CA policy exists but no assigned protection exists, or an assigned one has no deployed apps.
- **Skipped:** the Intune Plan 1 capability was not detected, or there are no protection policies and no such CA policies. Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Investigate:** unassigned policies or assigned ones without deployed apps exist, or a policy exposes no assignment state or no deployed-app count.

**Needs:** Graph `subscribedSkus`, `identity/conditionalAccess/policies`, `deviceAppManagement/iosManagedAppProtections` and `androidManagedAppProtections`; `CAInventory.TenantId` (optional).

**Not proven:** assignment coverage of the CA audience; that is a separate check.

<!--- Results --->
%TestResult%
