Checks that no user has high risk in Microsoft Entra ID Protection that nobody handled. High means Microsoft is highly confident that the account is compromised. As long as the risk stays open, an attacker may be able to keep using it.

**Review question:** Has the open risk of medium and low level been looked at too?

**How to read the result**
- **Passed:** no existing user has open high risk. Users with medium or low risk can still be listed; look at them too, because a policy for high risk does not reach them.
- **Failed:** one or more users are at risk with level high, or are confirmed compromised and not remediated yet.
- **Skipped:** Entra ID P2 is not detected, a Graph read fails, or Graph returns no usable risk state or level for a user and no other user has proven high risk.

The column **Counts** says per user whether the risk decides the result. A deleted account does not: an administrator can no longer dismiss its risk.

**Needs:** Graph (`subscribedSkus`, `identityProtection/riskyUsers`). No Log Analytics or ARM.

**Not proven:** the result is a point-in-time observation. A risk that was dismissed counts as handled, also when nobody investigated it. After you act on a user it can take some time before ID Protection shows it.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **ID Protection** > **Risky users** and open each user with **Yes** under Counts.
2. Look at the risk detections and the recent sign-ins, and ask the user whether they recognize them. Do not use email or Teams for that, because the account may be compromised.
3. **Compromised:** choose **Confirm user compromised**, then **Reset password** in the details of the risky user. Revoke the sessions, and check the registered methods, mailbox rules and app consents. The user keeps counting until the risk is remediated.
   - **Password from on-premises Active Directory:** a change by the user there only closes the risk with password hash synchronization and the setting **Allow on-premises password change to reset user risk**. A reset there by an administrator needs more, see [Generate a temporary password](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-remediate-unblock#generate-a-temporary-password).
   - **A user without a password:** use a risk policy with **Require risk remediation** (`MP.CA.Inv.Evidence-09`).
4. **A false alarm:** choose **Confirm user safe**. ID Protection then learns from it.
5. **Real but harmless**, such as a planned penetration test: choose **Dismiss user risk**. Never dismiss it only to get rid of the result.

**No usable risk state or level:** run the test again later. If it stays empty, look at that user in the portal.

**A deleted account:** nothing to do for this result. To remove it from the report, open a Microsoft support case.

To have most risks solved without an administrator, use the risk policies of `MP.CA.Inv.Evidence-09`.

See [Investigate risk](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-investigate-risk) and [Remediate risks and unblock users](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-remediate-unblock).

<!--- Results --->
%TestResult%
