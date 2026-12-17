Checks whether there is a country-based named location used by a CA policy to restrict access from unexpected countries.

**Review question:** Do you want to restrict access to these countries?

**How to read the result**
- **Passed:** at least one country-based named location is referenced by a policy's include or exclude locations, in any policy state. The finding lists each location with its countries, whether unknown countries are included, and the policies that use it.
- **Investigate:** no country-based location is referenced.
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** geographic blocking or effective scope.

<!--- Results --->
%TestResult%
