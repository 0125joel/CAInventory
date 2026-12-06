Checks whether an enabled CA policy responds to sign-in risk and/or user risk. Readable independent of a P2 license (it's the CA configuration, not the risk data itself); risk detection with no policy responding to it changes nothing about the actual risk.

**How to read the result**
- **Passed:** at least one enabled Conditional Access policy has sign-in risk or user risk levels.
- **Investigate:** the policies cannot be read.
- **Failed:** no enabled policy references sign-in or user risk.

**Needs:** Graph (`identity/conditionalAccess/policies`); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** grants and audience coverage are not assessed.

<!--- Results --->
%TestResult%
