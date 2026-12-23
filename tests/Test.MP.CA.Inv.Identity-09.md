Counts the people who hold the Global Administrator role: permanent, active time-bound and eligible assignments together, directly or through a group. Microsoft Learn recommends that you assign the Global Administrator role to fewer than five people in your organization, and to have two emergency access accounts with the role. Microsoft's Zero Trust Assessment has no number of its own here. CIS Microsoft 365 Foundations Benchmark v7.0.0 (1.1.3) asks for between two and four. So this check passes on two to four users and fails on one and from five onward. Eligible assignments count too, because an eligible admin can activate the role at any time. Group assignments are expanded to their members, transitively; service principals with the role are listed but not counted as people. Which of the permanent assignments belong to day-to-day admins instead of emergency accounts is judged by Identity-19, which knows the confirmed emergency account set. For the day-to-day admins: preferably eligible via PIM.

**Review question:** Do all of these people need the Global Administrator role?

**How to read the result**
- **Passed:** Two to four distinct users hold the Global Administrator role, and every principal has a type that Graph returned. The table lists each user with the assignment (Permanent, Active time-bound or Eligible) and the group it comes through, if any; a user with more than one assignment is listed once per assignment and counted once.
- **Failed:** Five or more distinct users hold the role. A group of which the members could not be read does not hide this; the summary says how many groups were not checked. Also one user: with one, nobody can step in when that account is locked out.
- **Skipped:** The role or group data cannot be read. Also when no user with the role could be read (for example only service principals hold it). Also when a group could not be read and fewer than five users are counted, because that group may add people. Also when a principal has no type that Graph returned and fewer than five users are counted, because that principal may be a person (reason: Principal type not returned).

**Needs:** Graph directory role definitions, active and eligible role schedule instances, and `groups/{id}/transitiveMembers` for role-assignable groups (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it). In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

**Not proven:** Eligible group membership through PIM for Groups is not expanded; only current members of an assigned group are counted. Whether a user is a person or a shared account is not checked, and service principals are not counted. Agents are not looked for: Microsoft does not allow the Global Administrator role for them (Learn, Authorization in Microsoft Entra Agent ID).

## How to fix

**Five or more:**

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Assignments** and look at Global Administrator.
2. Ask for each person which work needs this role, and give a smaller role that fits, such as Exchange Administrator or User Administrator.
3. Look also at groups that hold the role: every member counts.
4. Remove the Global Administrator assignment. An eligible assignment counts too, so making it eligible does not lower the number.

**Only one:** add a second one. Microsoft advises two emergency accounts that hold this role permanently.

Keep the two emergency accounts in your count: they are part of the two to four.

See [Best practices for Microsoft Entra roles](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/best-practices).

<!--- Results --->
%TestResult%
