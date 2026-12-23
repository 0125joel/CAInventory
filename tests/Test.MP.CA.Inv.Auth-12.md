Counts administrators who have no phishing-resistant method that they can use, and users who are MFA-capable but not registered. An MFA-capable but unregistered user gets stuck once CA enforcement kicks in; an administrator without a strong method is elevated risk.

**Review question:** Which of these users do we help before a policy requires the method?

**How to read the result**
- **Passed:** Every administrator has a registration row and a phishing-resistant method that they can use. Users who are reported as MFA-capable but not registered are listed.
- **Failed:** One or more administrators have no phishing-resistant method that they can use. This includes guest administrators. An administrator who signs in with an account of another organization (B2B guest or member, `#EXT#` in the user principal name) always counts, also without a row in the registration report: Microsoft does not support registering a passkey for an external user in your tenant, and accepts a phishing-resistant method only from the home tenant. Remove the role, or give the person an administrator account in this tenant. The table shows whether you trust the MFA of the home tenant; that trust does not give a pass, because the methods in the home tenant cannot be read. A guest with an account in this tenant can register a method and is judged like a member. A registered method that is turned off, excluded, not targeted, or not allowed by the key restrictions is named in the table as the reason; a certificate that the tenant treats as single-factor is named too.
- **Skipped:** No report rows remain after synchronization-account filtering. Also when an administrator of this tenant, or a disabled external account with a role, has no row in the registration report, so a phishing-resistant method could not be checked; the result names that administrator. Also when an administrator's phishing-resistant methods cannot be read (the strength, the methods policy, group members or the FIDO2 keys), and no administrator has a proven gap. The same holds when the users cannot be read, because an administrator from another organization can then not be told apart. Also when an invited account with a method has a user principal name of this tenant: it may have been converted to an internal user, and Graph does not say so.
- **Investigate:** an administrator has a method value this pack does not know, or only a certificate whose tenant rules decide per certificate. The result names the account and the values. Also when the user account of an agent (`agentUser`) holds a directory role, no other administrator has a proven gap and all of them could be checked: such an account cannot have a password or passkey, and Microsoft says it cannot get a privileged administrator role, so a person checks whether it needs the role.

**Needs:** Graph `reports/authenticationMethods/userRegistrationDetails`, `roleManagement/directory` role definitions and assignment and eligibility schedule instances, `groups/{id}/transitiveMembers`, `identity/conditionalAccess/authenticationStrength/policies` (the built-in Phishing-resistant MFA strength), `policies/authenticationMethodsPolicy` (the Passkey (FIDO2) and certificate settings with their targets, passkey profiles and key restrictions), and `users/{id}/authentication/fido2Methods` (v1.0, `UserAuthMethod-Passkey.Read.All`), read only for administrators whose passkey is subject to key restrictions. For the type of account: `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType`. Only for an administrator from another organization: `auditLogs/signIns` (`homeTenantId` of a recent interactive sign-in, for up to 20 administrators) and `policies/crossTenantAccessPolicy/default` and `partners`. Delegated use needs a role such as Global Reader; optional setting `CAInventory.TenantId`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.

**Not proven:** Report latency applies. Without attestation an AAGUID is not guaranteed (Learn), so the check trusts the AAGUID that Graph returns. Learn does not describe nested groups for method targets; the pack counts nested members. The methods of an external administrator in the home tenant cannot be read. The home tenant is known only when the sign-in log still holds an interactive sign-in of that administrator; otherwise the table gives the default trust setting.

## How to fix

The table gives the reason per administrator.

- **No phishing-resistant method:** let the person register a passkey, a security key or Windows Hello for Business at [aka.ms/mysecurityinfo](https://aka.ms/mysecurityinfo). Someone who cannot sign in strongly yet can start with a Temporary Access Pass.
- **The method is turned off, not targeted or excluded:** in the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Policies**, open the method and include the administrator.
- **The key is not allowed by the key restrictions:** give the person an allowed key, or add this model to the list under **Passkey (FIDO2)**.
- **An account from another organization (B2B):** that person cannot register a passkey in your tenant. Remove the role, or give the person an administrator account in your tenant.
- **Only a certificate:** if it counts as single-factor, or the rules decide per certificate, look under **Certificate-based authentication** > **Configure** which strength the certificate of this person gets. Make it multifactor only when a PIN or biometric protects the key. A passkey is the simpler way.
- **A method value the pack does not know:** look at the methods of the person in the Entra admin center and decide whether one of them is phishing-resistant.
- **The user account of an agent:** it cannot register a method. Remove the role unless the agent really needs it.
- **No row in the registration report:** the report runs behind. Run the test again later.

Do this before you turn on a policy that requires a phishing-resistant method.

See [Enable passkeys (FIDO2)](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2).

<!--- Results --->
%TestResult%
