Checks whether periodic access review definitions are set up that assess role assignments. Without review, privileged roles accumulate unnoticed over time. Requires Entra ID Governance/P2.

**How to read the result**
- **Passed:** Each of the six privileged roles (Global, Exchange, SharePoint, Teams, Security and Privileged Role Administrator) has an access-review definition that targets it and repeats weekly (every 1 to 4 weeks) or monthly, with no end date. A recurring series that has not started yet counts.
- **Skipped:** No Entra ID P2 or Governance. Also when the licenses or access-review definitions cannot be read.
- **Failed:** One or more of the six roles has no such definition. A one-time review, or a recurring review that ends, does not count.

**Needs:** Graph `subscribedSkus`, `identityGovernance/accessReviews/definitions` (v1.0) with `settings.recurrence` and `scope` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Execution, completion and the reviewers, notifications and auto-apply settings that CIS 5.3.3 also lists are not checked. Only the recurrence and end date of a definition that targets each of the six roles is verified. ZT 21855 is not built.

## How to fix

Create a review for each role that the result names:

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Governance** > **Privileged Identity Management** > **Microsoft Entra roles** > **Access reviews** and select **New**.
2. Choose the role.
3. Set **Frequency** to **Weekly** or **Monthly**, and **End** to **Never**. A review that happens once, or that ends, does not count.
4. Choose reviewers who know who needs the role. Do not let administrators approve only themselves.
5. Decide what happens when a reviewer does not answer. Do not let a review remove your emergency accounts.

See [Create an access review of Microsoft Entra roles in PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-create-roles-and-resource-roles-review).

<!--- Results --->
%TestResult%
