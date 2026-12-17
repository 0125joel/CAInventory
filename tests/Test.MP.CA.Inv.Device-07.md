Reads who may register and join devices and whether MFA is required for that. Microsoft Learn (Manage device identities): "We recommend organizations use the Register or join devices user action" in Conditional Access instead of the legacy tenant-wide MFA setting; Microsoft's Zero Trust Assessment (test 21872) asks for the same. So only an enabled CA policy on the 'Register or join devices' user action (urn:user:registerdevice) that requires MFA counts, and the legacy setting should be off: Microsoft warns that the policy is not properly enforced otherwise. A policy requires MFA when MFA or an authentication strength is its only grant control (Test-CAInvPolicyRequiresMfa). Joining a device without MFA undermines 'require compliant/hybrid device' controls.

**How to read the result**
- **Passed:** an enabled CA policy on the register-device user action requires MFA, the legacy setting is `notRequired`, and the quota is 10 or less (or none is returned). The table lists each policy with whether it requires MFA.
- **Failed:** the table shows the legacy setting, the matching CA policies and the device limit. Failed when the legacy setting is `required` and an enabled policy targets device registration (Microsoft Learn says such a policy is then not properly enforced). Failed when the legacy setting is `required` and no policy exists: MFA is enforced by the legacy setting only, and Microsoft recommends the policy instead. Failed when the legacy setting is `notRequired` and no enabled policy targets device registration. Failed when the legacy setting is `notRequired` and enabled policies target device registration but none requires MFA. Failed when the device limit per user is above 10.
- **Skipped:** The MFA value is missing or unrecognized, or data cannot be read.

**Device limit:** Microsoft's Zero Trust Assessment (test 21837) asks for a limit of 10 devices per user or fewer. The Microsoft default is 50. A limit above 10 is Failed. The source is named here and in the result.

**Needs:** Graph `policies/deviceRegistrationPolicy` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional).

**Not proven:** The effective user scope of the policy is not verified: which users it includes or excludes is not judged, and neither are other conditions of the policy.

<!--- Results --->
%TestResult%
