# Evidence-07: No user with open high risk

Checks that no user has high risk in Microsoft Entra ID Protection that nobody handled. High means Microsoft is highly confident that the account is compromised.

**Review question:** Has the open risk of medium and low level been looked at too?

**How to read the result**
- **Passed:** no existing user has open high risk. Users with medium or low risk can still be listed; look at them too, because a policy for high risk does not reach them.
- **Failed:** one or more users are at risk with level high, or are confirmed compromised and not remediated yet.
- **Investigate:** a risk state or level has a value that this check does not know, and no other user has proven high risk. Also when a Graph read fails, or Graph returns no risk state or level for a user and no other user has proven high risk.
- **Skipped:** Entra ID P2 is not detected.

The column **Counts** says per user whether the risk decides the result. A deleted account does not: an administrator can no longer dismiss its risk. To remove it from the report, open a Microsoft support case.

**Needs:** Graph (`subscribedSkus`, `identityProtection/riskyUsers`). No Log Analytics or ARM.

**Not proven:** the result is a point-in-time observation. A risk that was dismissed counts as handled, also when nobody investigated it. After you act on a user it can take some time before ID Protection shows it.
