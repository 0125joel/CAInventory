Checks whether the compliant network condition (Global Secure Access) is enabled and used by CA. Precheck via the automatically created named location "All Compliant Network Locations": if it's missing, the condition was never enabled and the check is skipped. If it exists, the Global Secure Access settings are read from the beta endpoint, which is preview and varies by target cloud; an unreadable endpoint gives Investigate.

**Review question:** Do you want to use Global Secure Access as a compliant network?

**How to read the result**
- **Passed:** this test does not return Passed.
- **Skipped:** no compliant-network named location exists.
- **Investigate:** a compliant-network location exists (review its use and scope in CA policies), including when Global Secure Access settings return no data, or the data could not be read.

**Needs:** Graph `identity/conditionalAccess/namedLocations` (beta: the compliant network location is a beta-only type) and `networkAccess/settings/conditionalAccess` (beta, `signalingStatus`); `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** the test does not check compliant-network use in CA policies; that stays a review item.

<!--- Results --->
%TestResult%
