Reads who may register and join devices and whether MFA is required for that. First checks whether a CA policy with the 'Register or join devices' user action (urn:user:registerdevice) is active; if so, that policy is authoritative and the legacy tenant-wide toggle should be off (otherwise the CA policy is not enforced correctly, per Microsoft's own warning). Without such a policy, the legacy toggle remains the signal to assess: joining a device without MFA undermines 'require compliant/hybrid device' controls.

**How to read the result**
- **Passed:** MFA for device registration is enforced once: either an enabled CA policy targets the register-device user action and the legacy setting is `notRequired`, or the legacy setting is `required` and no such policy exists. The quota is 10 or less (or none is returned).
- **Failed:** the table shows the legacy setting, the matching CA policies and the device limit. Devices can be registered without MFA (legacy setting is `notRequired` and no policy targets device registration), or the device limit per user is above 10. Also Failed when the legacy setting is `required` while an enabled policy targets device registration: Microsoft Learn says such a policy is then not properly enforced.
- **Skipped:** The MFA value is missing or unrecognized, or data cannot be read.

**Device limit:** CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.1.4.2, recommends a maximum of 10 devices per user. The Microsoft default is 50, and Microsoft gives no recommendation of its own. A limit above 10 is Failed. The pack has no CIS framework mapping, so this check carries no CIS tag; the benchmark is named here and in the result.

**Needs:** Graph `policies/deviceRegistrationPolicy` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional).

**Not proven:** Policy grant and effective scope were not verified.

<!--- Results --->
%TestResult%
