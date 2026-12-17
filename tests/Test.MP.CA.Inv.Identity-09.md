Counts the people who hold the Global Administrator role: permanent, active time-bound and eligible assignments together, directly or through a group. Microsoft recommends that you assign the Global Administrator role to fewer than five people in your organization, so this check passes on one to four users and fails from five onward. Eligible assignments count too, because an eligible admin can activate the role at any time. Group assignments are expanded to their members, transitively; service principals with the role are listed but not counted as people. How many of these admins are emergency accounts is worked out by Identity-19, which knows the confirmed emergency account set. For the day-to-day admins: preferably eligible via PIM.

**Review question:** Do all of these people need the Global Administrator role?

**How to read the result**
- **Passed:** One to four distinct users hold the Global Administrator role. The table lists each user with the assignment (Permanent, Active time-bound or Eligible) and the group it comes through, if any; a user with more than one assignment is listed once per assignment and counted once.
- **Failed:** Five or more distinct users hold the role.
- **Investigate:** No user with the role could be read (for example only service principals hold it).
- **Skipped:** Data could not be read or was incomplete. The result gives the reason, and the missing permission when it is known.

**Needs:** Graph directory role definitions, active and eligible role schedule instances, and `groups/{id}/transitiveMembers` for role-assignable groups (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Eligible group membership through PIM for Groups is not expanded; only current members of an assigned group are counted. Whether a user is a person or a shared account is not checked, and service principals are not counted.

<!--- Results --->
%TestResult%
