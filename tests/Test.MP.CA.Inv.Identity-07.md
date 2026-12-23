A dynamic group whose membership processing is paused, or whose last processing failed. Membership can as a result be stale, which skews your effective CA scope without you seeing it.

**How to read the result**
- **Passed:** Every group with a dynamic membership rule reports processing state On, and the last processing of every such group that an enabled or report-only policy includes or excludes is Succeeded. The table lists the groups with their state and last result.
- **Skipped:** No dynamic group is returned. Also when the groups, the policies or the status of a group cannot be read and no gap is proven. Also when a dynamic group reports no processing state and none is paused. Also when a dynamic group set to On that a policy uses has no finished last processing (Running, NotStarted, or not reported), because it is not known whether its membership is up to date (reason: Last processing status not final).
- **Failed:** A dynamic group has a processing state other than On, or a group that a policy uses reports a failed last processing (status Failed, with the error message when Graph returns one). A group that could not be read does not hide a paused or failed group; the result says how many checks could not be made.

**Needs:** Graph `groups` with `membershipRuleProcessingState` (Read-CAInvGraph), `identity/conditionalAccess/policies`, and beta `groups/{id}` with `membershipRuleProcessingStatus` for each dynamic group that a policy uses. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The membership rules are not checked. The last processing status is read only for groups that a policy includes or excludes and that are set to On.

## How to fix

In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Groups** > **All groups** and open the group in the table.

- **Paused:** turn **Pause processing** off on the **Dynamic membership rules** page. Find out first why it was paused.
- **Processing failed:** read the error in the table, correct the rule on that same page and save it. Common causes are an attribute that is not supported and a missing `-and` or `-or`.
- **Last processing not finished:** wait and run the test again. Adding a space at the end of the rule and saving it starts the processing again.

Look at the members afterwards. A policy that uses the group follows the new membership.

See [Troubleshoot dynamic membership groups](https://learn.microsoft.com/en-us/entra/identity/users/groups-troubleshooting).

<!--- Results --->
%TestResult%
