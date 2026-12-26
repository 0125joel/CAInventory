Self-service password reset that is set up weakly lets an attacker reset a password. Set up too narrowly, people depend on the help desk.

**Not proven:** that reset is set up well. Graph shows only whether a user may reset (`isSsprEnabled`), not the targeting or the writeback.

[What to confirm, and how to record it](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Auth-15.md).

## How to fix

Review the Password reset settings and record the review in `CAInventory.ManualConfirmations`.

See [Enable self-service password reset](https://learn.microsoft.com/en-us/entra/identity/authentication/tutorial-enable-sspr).

<!--- Results --->
%TestResult%
