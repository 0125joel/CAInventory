Without a limit, a guest signs in again only after 90 days without use. A stolen session cookie of a guest (MITRE ATT&CK T1539) stays usable all that time.

**Not proven:** That a guest really sees a prompt: that also depends on what their home tenant and device keep signed in.

[Which users, policies and resources count, and what the check reads](https://github.com/0125joel/CAInventory/blob/main/docs/checks/Identity-26.md).

## How to fix

Set a sign-in frequency of 1 day or less for guests on all resources, or block them. See [Conditional Access adaptive session lifetime policies](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-session-lifetime).

<!--- Results --->
%TestResult%
