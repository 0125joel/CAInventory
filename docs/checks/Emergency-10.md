# Emergency-10: Alert when an emergency account signs in

Checks whether a sign-in of an emergency account sets off an alert. An emergency account is used rarely, so every sign-in is a signal. Microsoft's guidance is to alert on each sign-in, with Azure Monitor, Microsoft Sentinel or another tool. Emergency-06 only asks a person about the procedure; this check reads the alert rules that the tenant can show.

**How to read the result**
- **Passed:** every emergency account is named in an alert rule that counts (see below), or a person confirmed in the last 90 days that another tool raises the alert.
- **Investigate:** the normal result when the tenant shows no proof. The table gives the reason per rule: no rule names an account, a rule is off, reaches nobody, makes no incident, looks at part of the time only, does not go off at the first sign-in, or its query has more in it than the accounts. Also when no workspace gets the interactive sign-in logs, when no emergency account is configured or a configured one does not exist, or when the Azure connection or a read fails.
- **Failed:** never. An alert in another tool cannot be read, so a missing proof is a question for a person, not a fault.

**What counts:** an alert rule in Azure Monitor (scheduled query rule) or Microsoft Sentinel (Scheduled or near-real-time) of the workspace that receives the Entra sign-in logs, when all of this holds:
- the rule is on;
- its query reads `SigninLogs` and filters only on the accounts with one `where` of `==`, `=~`, `in` or `in~`, joined by `or`;
- it goes off at the first sign-in: a threshold of more than 0, counted per evaluation;
- it looks at all the time: the look-back covers the evaluation frequency;
- it reaches somebody: an action group that is on and has at least one receiver that is not switched off, or, for Microsoft Sentinel, an incident is created.

`UserId` has to be compared with the object id and `UserPrincipalName` with the name. With `==` and `in` the value must be in lower case, because these compare case and the log holds lower case. When the rule splits by a dimension, it has to take every value.

**Needs:** Azure Reader on the subscription of the workspace, and Log Analytics Reader on the workspace; Graph `User.Read.All` for the accounts. Maester settings `CAInventory.EmergencyAccountId` and/or `CAInventory.EmergencyAccountUpn`; `CAInventory.LookbackDays` and the Log Analytics workspace of the sign-in logs (see Evidence-06).

Microsoft Sentinel answers 404 when it is not onboarded to the workspace. That is read as no Sentinel, not as an error.

**Not proven:**
- that somebody acts on the alert;
- alert processing rules, automation, and a mute or suppression time in the rule, which can hide a second sign-in shortly after the first;
- rules in another subscription than the one of the workspace;
- rules in a workspace that this account cannot read, which the result names;
- Defender custom detections and other tools, which are only proven by the manual confirmation;
- non-interactive sign-ins, because the query shape of Microsoft Learn reads `SigninLogs` only.
