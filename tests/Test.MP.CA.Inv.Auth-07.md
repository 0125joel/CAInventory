A method with demonstrable usage that does not appear in the allowedCombinations of the planned strength. That is a high-severity migration risk: those users lose their working sign-in method once it's enabled.

**How to read the result**
- **Passed:** Every observed method matches at least one returned strength combination, and no usage is unmapped or without a policy row.
- **Investigate:** No failing method was found, but some observed methods or strength mappings are unknown, or an observed method has no policy row.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with interactive and noninteractive sign-in categories is available for measured usage. Also Skipped when no authentication method use was observed in the window (nothing to compare). Also when data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.
- **Failed:** An observed method has no mapped mode in any returned strength combination (checked first, so it wins over Investigate).

**Needs:** The same inputs as the method matrix: Graph (authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups); Azure ARM (`Read-CAInvArm`); Log Analytics (through the Azure connection, or the optional `CA.Inv.LogAnalytics` connection); settings `CAInventory.LookbackDays`, `CAInventory.WorkspaceId`, optional `CAInventory.TenantId`.

**Not proven:** It does not establish that the strength is enforced or that all usage was collected. The comparison uses all returned authentication strengths, not only those a policy enforces.

<!--- Results --->
%TestResult%
