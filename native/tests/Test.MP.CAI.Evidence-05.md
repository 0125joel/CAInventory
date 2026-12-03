The window you can actually use for usage analysis. If there's a readable Log Analytics workspace, the desired window extends up to the workspace retention, with a ceiling (-MaxLookbackDays). If there isn't, Graph retention applies and that is license-dependent: seven days on Entra ID Free, thirty on P1 and P2. If the window is shorter than requested, we say so honestly, because not measured is not the same as not used. Note that security signals have their own table (risky sign-ins seven, thirty, or ninety days depending on license; risky users with no limit); this window concerns the audit and sign-in logs.

**Review question:** Is this lookback window enough to be able to demonstrate the rollout?

<!--- Results --->
%TestResult%
