The Microsoft Entra service limits page lists the scenarios that support nested groups, for example Conditional Access. The registration campaign is not among them. Learn does not say literally that nested groups are unsupported, so this check does not count on them. It finds every targeted group (include and exclude) that has members only through nested groups. Learn does state that a user in both an excluded and an included group is excluded.

**How to read the result**
- **Passed:** Group targets of the campaign have no nested-only members. Deleted targeted groups are listed but do not change the result.
- **Failed:** Nested-only members exist in a targeted group.
- **Skipped:** The campaign is disabled or has no group targets, or every targeted group was deleted. Also when data cannot be read.

**Needs:** Graph `policies/authenticationMethodsPolicy`, `groups/{id}/members` and `transitiveMembers`; optional setting `CAInventory.TenantId`.

**Not proven:** How the campaign handles nested members is not documented, so a Failed result means the outcome cannot be relied on, not that nested members are proven to be left out or included. A pass only means none were found.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Registration campaign** and note the groups that the campaign includes and excludes.
2. For each group in the table, add the nested members as direct members, or select the nested group itself in the campaign.
3. Remove groups that no longer exist from the campaign, or replace them. A deleted excluded group keeps nobody out any more.
4. Look at the excluded groups first. Someone who should be left out, such as an emergency account, may be asked to register now.

See [Run a registration campaign](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign).

<!--- Results --->
%TestResult%
