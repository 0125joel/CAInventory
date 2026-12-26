# Identity-07: Dynamic groups process their membership rule

A dynamic group whose membership processing is paused, or whose last processing failed. Membership can as a result be stale, which skews your effective CA scope without you seeing it.

**How to read the result**
- **Passed:** Every dynamic group (`groupTypes` holds DynamicMembership) reports processing state On, and the last processing of every such group that an enabled or report-only policy includes or excludes, or that is nested in one, is Succeeded. The table lists the groups with their state and last result, or Not read for a dynamic group that no policy uses, directly or nested. A group that was changed to assigned members can keep its old rule and is not a dynamic group.
- **Skipped:** No dynamic group is returned. Also when the groups, the policies, the members of a used group or the status of a group cannot be read and no gap is proven. Also when a dynamic group reports no processing state and none is paused. Also when a dynamic group set to On that a policy uses has no finished last processing (Running, NotStarted, or not reported), because it is not known whether its membership is up to date (reason: Last processing status not final).
- **Failed:** A dynamic group has a processing state other than On, or a group that a policy uses, or that is nested in one, reports a failed last processing (status Failed, with the error message when Graph returns one). A group that could not be read does not hide a paused or failed group; the result says how many checks could not be made.
- **Investigate:** a group with a failed last processing is used only by a policy with a state that this pack does not know.

**Needs:** Graph `groups` with `groupTypes` and `membershipRuleProcessingState` (Read-CAInvGraph), `identity/conditionalAccess/policies`, `groups/{id}/transitiveMembers` for each group that a policy uses (to find nested groups), and beta `groups/{id}` with `membershipRuleProcessingStatus` for each dynamic group that a policy uses or that is nested in one. Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** The membership rules are not checked. The last processing status is read only for groups that a policy includes or excludes, or that are nested in one, and that are set to On.
