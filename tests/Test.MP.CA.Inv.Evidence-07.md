Counts the users with active risk (Identity Protection, requires P2). Risk-based CA policies rely on these signals; without P2 they don't exist and every risk-based control is meaningless.

**Review question:** Have these risk signals been handled?

**How to read the result**
- **Passed:** no returned risky user has an active risk state (anything other than none, dismissed, remediated or confirmed safe).
- **Investigate:** one or more users have active risk, or a risky user has no risk state.
- **Skipped:** Entra ID P2 is not detected. Also when a Graph read fails.

**Needs:** Graph (`subscribedSkus`, `identityProtection/riskyUsers`); optionally `CAInventory.TenantId`. No Log Analytics or ARM.

**Not proven:** the result is a point-in-time observation.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Protection** > **Risky users** and open each user in the result.
2. Look at the risk detections and the recent sign-ins, and ask the user whether they recognize them.
3. **Compromised:** confirm it, reset the password, revoke the sessions, and check the registered methods, mailbox rules and app consents.
4. **A false alarm:** choose **Confirm user safe**. ID Protection then learns from it.
5. **Real but harmless**, such as a planned penetration test: choose **Dismiss user risk**. Never dismiss it only to get rid of the result.

**A user has no risk state:** run the test again later. If it stays empty, look at that user in the portal.

To have most risks solved without an administrator, use the risk policies of `MP.CA.Inv.Evidence-09`.

See [Remediate risks and unblock users](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-remediate-unblock).

<!--- Results --->
%TestResult%
