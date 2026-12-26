# Condition-02: Geographic access restriction

Checks whether an enabled Conditional Access policy blocks sign-ins by location for all users and all resources, so people cannot sign in from anywhere in the world. Microsoft Learn describes this policy but does not require it, and the Zero Trust Assessment has no test for it, so CIS decides: CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.2.2.15, a Level 2 recommendation.

**How to read the result**
- **Passed:**
  - the policies that are on, with no other condition than their locations, block sign-ins for all users and all resources together: each policy either includes all locations except at least one excluded location, or includes at least one country-based or untrusted IP-based named location. Their included users together reach every enabled user (as Condition-07 counts users per policy).
  - A policy for one group covers only that group. Two policies for two groups that together reach every user pass. Excluded users and groups are only named; they do not make the result Failed, because travel exceptions are normal.
  - The finding lists the policies with what they block and what they except.
  - When a policy that counts excludes single applications, the fact 'Excluded applications' says so and points to MP.CA.Inv.Foundation-12, which judges those exclusions.
  - A policy that excludes `Office365` does not count, because that also excludes Exchange Online, SharePoint Online and Teams.
- **Failed:** no such policy is on, or the policies that are on leave a user out of every block. The finding names the users that no block reaches, and lists the policies that would count but are report-only or off. When there are none, it lists the country-based named locations and the policies that use them.
- **Skipped:** Data cannot be read.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** that the chosen countries or locations are right, and the effective scope of the policy. The location blocks of two policies are not added up as sets of locations; each policy counts for its own locations, and the users are added up.
