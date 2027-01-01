# Auth-12: Every administrator has a phishing-resistant method

Counts administrators who have no phishing-resistant method that they can use, and users who registered for MFA with only methods that the methods policy does not allow. Such a user gets stuck once a policy requires MFA. An administrator without a strong method is elevated risk.

**Review question:** Which of these users do we help before a policy requires the method?

**How to read the result**
- **Passed:** Every administrator has a registration row and a phishing-resistant method that they can use. Users whose registered methods are not allowed are listed in the table. Also when no report rows remain after synchronization-account filtering, or no enabled user with an administrator role is in the report, because there is then no user to judge. The user account of an agent does not decide here: it is named in the table and the fact "Agents", and `MP.CA.Inv.Identity-29` judges its privileged roles.
- **Failed:** One or more administrators have no phishing-resistant method that they can use. See "What counts".
- **Investigate:** An administrator has a method value this pack does not know, or only a certificate whose tenant rules decide per certificate. The table names the account and the values. Also when:
  - an enabled administrator of this tenant has no row in the registration report. The table names that administrator, and the check does not judge them until the report has the row;
  - an administrator's phishing-resistant methods cannot be read (the strength, the methods policy, group members or the FIDO2 keys), and no administrator has a proven gap;
  - the users cannot be read, because an administrator from another organization can then not be told apart;
  - an invited account with a method has a user principal name of this tenant. It may have been converted to an internal user, and Graph does not say so.

**What counts**
- A disabled account with a role does not count when it has no row: the report leaves out disabled accounts (Microsoft Learn). The finding gives their number.
- Guest administrators count.
- An account for directory synchronization does not count. When it also holds another role, it is an administrator and it counts: Microsoft says the synchronization role is for nothing else ([Learn](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference#directory-synchronization-accounts)).
- The user account of an agent (`agentUser`) does not count as an administrator: Microsoft says it cannot register a method, and it cannot get a privileged administrator role. The table names it with its role; `MP.CA.Inv.Identity-29` judges the role.
- A guest with an account in this tenant can register a method and is judged like a member.
- An administrator who signs in with an account of another organization (B2B guest or member, `#EXT#` in the user principal name) always counts, also without a row in the registration report. Microsoft does not support registering a passkey for an external user in your tenant, and accepts a phishing-resistant method only from the home tenant. Remove the role, or give the person an administrator account in this tenant.
- The table shows whether you trust the MFA of the home tenant. That trust does not give a pass, because the methods in the home tenant cannot be read.
- A registered method that is turned off, excluded, not targeted, or not allowed by the key restrictions is named in the table as the reason. A certificate that the tenant treats as single-factor is named too.

**Needs:**
- Graph `reports/authenticationMethods/userRegistrationDetails`.
- `roleManagement/directory` role definitions and assignment and eligibility schedule instances, and `groups/{id}/transitiveMembers`. In a tenant without Entra ID P2 or Governance (`subscribedSkus`) the roles come from `roleManagement/directory/roleAssignments`, because there are no PIM schedules.
- `identity/conditionalAccess/authenticationStrength/policies` (the built-in Phishing-resistant MFA strength).
- `policies/authenticationMethodsPolicy` (the Passkey (FIDO2) and certificate settings with their targets, passkey profiles and key restrictions).
- `users/{id}/authentication/fido2Methods` (v1.0, `UserAuthMethod-Passkey.Read.All`), read only for administrators whose passkey is subject to key restrictions.
- `users` with `userType`, `userPrincipalName`, `externalUserState` and `creationType`, for the type of account.
- Only for an administrator from another organization: `auditLogs/signIns` (`homeTenantId` of a recent interactive sign-in, for up to 20 administrators) and `policies/crossTenantAccessPolicy/default` and `partners`.
- Delegated use needs a role such as Global Reader. Optional setting `CAInventory.TenantId`.

**Not proven:** Report latency applies. Without attestation an AAGUID is not guaranteed (Learn), so the check trusts the AAGUID that Graph returns. Learn does not describe nested groups for method targets; the pack counts nested members. The methods of an external administrator in the home tenant cannot be read. The home tenant is known only when the sign-in log still holds an interactive sign-in of that administrator. Otherwise the table gives the default trust setting. Someone who is only eligible for membership of a group with a role (PIM for Groups) is not seen.
