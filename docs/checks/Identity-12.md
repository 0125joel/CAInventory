# Identity-12: Access reviews for privileged roles

Checks whether access review definitions assess the assignments of privileged roles. Without review, privileged roles pile up unnoticed. It requires Entra ID Governance or P2.

**How to read the result**
- **Passed:** Each of the six privileged roles (Global, Exchange, SharePoint, Teams, Security and Privileged Role Administrator) has an access-review definition that targets it and repeats weekly (every 1 to 4 weeks) or monthly, with no end date. It covers all users with an active and with an eligible assignment; one review for active and one for eligible assignments count together. A recurring series that has not started yet counts.
- **Investigate:** The licenses or access-review definitions cannot be read.
- **Skipped:** No Entra ID P2 or Governance.
- **Failed:** One or more of the six roles has no such definition. A one-time review, or a recurring review that ends, does not count. Nor does a review of only inactive users, guests, chosen people or service principals, or of only active or only eligible assignments (Microsoft Learn, scope of an access review); the table says so.

**Needs:** Graph `subscribedSkus`, `identityGovernance/accessReviews/definitions` (v1.0) with `settings.recurrence` and `scope` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Execution, completion and the reviewers, notifications and auto-apply settings that CIS 5.3.3 also lists are not checked. Only the recurrence and end date of a definition that targets each of the six roles is verified. ZT 21855 is not built.
