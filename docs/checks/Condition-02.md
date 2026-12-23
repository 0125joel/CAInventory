# Condition-02: Geographic access restriction

Checks whether an enabled Conditional Access policy blocks sign-ins by location for all users and all resources, so people cannot sign in from anywhere in the world. Microsoft Learn describes this policy but does not require it, and the Zero Trust Assessment has no test for it, so CIS decides: CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.2.2.15, a Level 2 recommendation.

**How to read the result**
- **Passed:**
  - at least one policy that is on blocks sign-ins for all users and all resources, with no other condition than its locations, and either includes all locations except at least one excluded location, or includes at least one country-based or untrusted IP-based named location.
  - The finding lists the policies with what they block and what they except.
  - When a policy that counts excludes single applications, the fact 'Excluded applications' says so and points to MP.CA.Inv.Foundation-12, which judges those exclusions.
  - A policy that excludes `Office365` does not count, because that also excludes Exchange Online, SharePoint Online and Teams.
- **Failed:** no such policy is on. The finding lists the policies that would count but are report-only or off. When there are none, it lists the country-based named locations and the policies that use them.
- **Skipped:** Data cannot be read.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** that the chosen countries or locations are right, and the effective scope of the policy.
