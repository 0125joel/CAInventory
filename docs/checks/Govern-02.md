# Govern-02: Governance and maintainability

The governance questions (design owner, change process, naming/documentation, test and rollback procedure) cannot be read from the tenant. This check flags that a human must confirm them from the manual register. Without documented governance, the baseline drifts unnoticed.

**Review question:** Is this governance point assigned and documented?

**How to read the result**
- **Passed:** `CAInventory.ManualConfirmations` contains `MP.CA.Inv.Govern-02=yyyy-MM-dd` with a date in the last 365 days. The pack records the review and does not verify the content.
- **Investigate:** no valid confirmation is recorded. Ownership, change and review process, naming and documentation, and test, rollback and emergency procedures must be confirmed manually.

**Needs:** nothing is read from the tenant. Optional Maester setting `CAInventory.ManualConfirmations`.

**Not proven:** the test reads no data; the governance points must be confirmed from the manual governance register.
