A method that is on and registered, but shows no observable usage within the window. Candidate for phase-out, low severity, always review: a long tail of occasional usage can fall outside the window.

**How to read the result**
- **Passed:** No enabled method with registered users has zero observed use, and no usage is unmapped. Or one or more enabled, registered methods have zero observed use in the window: the result lists them, so you can turn off what nobody needs. No norm asks to turn off an unused method, so this is not a Failed result.
- **Skipped:** no Azure context matching `CAInventory.TenantId` (or the Graph tenant when unset), Log Analytics is not reachable through Azure or `CA.Inv.LogAnalytics`, or no diagnostic workspace with interactive and noninteractive sign-in categories is available for measured usage. A workspace that no longer exists counts as absent, and the reason names it. Also when the pack does not know a sign-in value; the result names it, and with unused methods it names both, because a listed method may be used under an unknown value. Also when the matrix inputs could not be read.

**Needs:** The same inputs as the method matrix: Graph (authentication methods policy, authentication strengths, `reports/authenticationMethods/userRegistrationDetails`, directory roles and `transitiveMembers` of role-assigned groups); Azure ARM (`Read-CAInvArm`); Log Analytics (through the Azure connection, or the optional `CA.Inv.LogAnalytics` connection); settings `CAInventory.LookbackDays`, `CAInventory.WorkspaceId`, optional `CAInventory.TenantId`. A diagnostic workspace that no longer exists is treated as absent.

**Not proven:** This is not proof of complete log collection. Infrequent use, incomplete collection and the migration state of the methods policy must be considered before a method is phased out. The sign-in log writes "OATH verification code" for both hardware and software OATH tokens, so that use counts as Software OATH.

<!--- Results --->
%TestResult%
