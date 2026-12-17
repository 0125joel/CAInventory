The Conditional Access control 'Require app protection policy' only works together with app protection policy from Intune. If that policy doesn't exist, or is assigned to nobody, no user can satisfy the control and everyone it applies to gets blocked. In the portal, an unassigned policy looks like it's handled. The check reads the iOS and Android policies separately, since only there does it show whether a policy is actually assigned.

**How to read the result**
- **Passed:** the table lists each iOS and Android app protection policy with its assignment and deployed apps. No unassigned policy or assigned policy without deployed apps exists, and no non-disabled CA policy requiring app protection lacks an assigned, populated protection. App protection policies that are not assigned or have no apps are listed: they protect nobody, but nobody is blocked by them.
- **Failed:** such a CA policy exists and an assigned protection reports 0 deployed apps, or every protection reports whether it is assigned and none is. This is judged before a missing value is considered.
- **Skipped:** the Intune Plan 1 capability was not detected, or there are no protection policies and no such CA policies. Also when data cannot be read. Also when a policy exposes no assignment state or no deployed-app count and no gap is proven. A value that is not returned shows as `Not known` in the table.

**Needs:** Graph `subscribedSkus`, `identity/conditionalAccess/policies`, `deviceAppManagement/iosManagedAppProtections` and `androidManagedAppProtections`; `CAInventory.TenantId` (optional).

**Not proven:** assignment coverage of the CA audience; that is a separate check.

<!--- Results --->
%TestResult%
