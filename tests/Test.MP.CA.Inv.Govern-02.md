The governance questions (design owner, change process, naming/documentation, test and rollback procedure) cannot be read from the tenant. This check flags that a human must confirm them from the manual register. Without documented governance, the baseline drifts unnoticed.

**Review question:** Is this governance point assigned and documented?

**How to read the result**
- **Passed:** `CAInventory.ManualConfirmations` contains `MP.CA.Inv.Govern-02=yyyy-MM-dd` with a date in the last 365 days. The pack records the review and does not verify the content.
- **Investigate:** no valid confirmation is recorded. Ownership, change and review process, naming and documentation, and test, rollback and emergency procedures must be confirmed manually.

**Needs:** nothing is read from the tenant. Optional Maester setting `CAInventory.ManualConfirmations`.

**Not proven:** the test reads no data; the governance points must be confirmed from the manual governance register.

## How to fix

Agree on these points and write them down:

1. **Owner:** who decides about the design of the policies.
2. **Changes:** how a change is asked for, checked by a second person and recorded.
3. **Names and documentation:** what a policy is called, and where its purpose is written down.
4. **Testing:** how a policy is tested in Report-only before it goes on.
5. **Going back:** how to undo a change, and what to do when people are locked out.

When all five are in place, record it in `CAInventory.ManualConfirmations`: `MP.CA.Inv.Govern-02=yyyy-MM-dd`, with the date of the check. It is valid for 365 days.

<!--- Results --->
%TestResult%
