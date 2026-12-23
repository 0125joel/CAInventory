Checks whether an enabled Conditional Access policy blocks sign-ins by location for all users and all resources, so people cannot sign in from anywhere in the world. Microsoft Learn describes this policy but does not require it, and the Zero Trust Assessment has no test for it, so CIS decides: CIS Microsoft 365 Foundations Benchmark v7.0.0, 5.2.2.15, a Level 2 recommendation.

**How to read the result**
- **Passed:** at least one policy that is on blocks sign-ins for all users and all resources, with no other condition than its locations, and either includes all locations except at least one excluded location, or includes at least one country-based or untrusted IP-based named location. The finding lists the policies with what they block and what they except. When a policy that counts excludes single applications, the summary says so and points to MP.CA.Inv.Foundation-12, which judges those exclusions. A policy that excludes `Office365` does not count, because that also excludes Exchange Online, SharePoint Online and Teams.
- **Failed:** no such policy is on. The finding lists the policies that would count but are report-only or off. When there are none, it lists the country-based named locations and the policies that use them.
- **Skipped:** Data cannot be read.

**Needs:** Graph `identity/conditionalAccess/namedLocations` and `identity/conditionalAccess/policies`; `CAInventory.TenantId` (optional, checked against the connected tenant).

**Not proven:** that the chosen countries or locations are right, and the effective scope of the policy.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Conditional Access** > **Named locations** and create a location with the countries people work from, or with your own IP ranges.
2. Go to **Policies** and create a policy:
   - **Users:** include **All users**, exclude your emergency accounts.
   - **Target resources:** **All resources**.
   - **Network:** include **Any network or location**, exclude the location from step 1.
   - **Conditions:** no others.
   - **Grant:** **Block access**.
3. Start with **Report-only** and look at who would be blocked, such as people on holiday or abroad for work. Agree how they ask for an exception. Then set the policy to **On**.

**The result lists a policy that is off or in Report-only:** you do not need a new one. Check that policy and set it to **On**.

An attacker can use a VPN in an allowed country. This policy keeps out much noise, but it does not replace MFA.

See [Block access by location](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-by-location).

<!--- Results --->
%TestResult%
