Checks whether the tenant trusts MFA or device compliance from an external partner tenant (cross-tenant inbound trust). Precheck: without guests in the tenant this does not apply, and this check is Skipped.

**Review question:** Do you trust the MFA and device claims from this partner tenant?

**How to read the result**
- **Passed:** No explicit cross-tenant partner organization accepts external MFA, compliant-device or hybrid-joined-device claims, or you accepted every one that does.
- **Investigate:** A partner you did not accept accepts such claims (an organizational trust choice).
- **Skipped:** No guests are returned. Also when data cannot be read.

**Accepting:** to accept a partner organization (by its tenant id) you checked, add an entry to `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-14|<partner tenant id>=yyyy-MM-dd`. It is valid for 365 days. Accepted items stay in the table with Accepted = Yes. When all are accepted the result is Passed; when others remain, the result says how many you accepted.

**Needs:** Graph `users` and `policies/crossTenantAccessPolicy/partners` (Read-CAInvGraph). Setting `CAInventory.TenantId` (optional; when set, the Graph connection must match it).

**Not proven:** Inherited default trust is not evaluated, nor complete guest coverage.

## How to fix

Look at each partner in the table and ask whether you trust how that organization does MFA and manages devices. Trust means that your policy accepts their check instead of doing its own.

- **You trust it:** accept the partner, see below.
- **You do not, or the cooperation ended:** In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **External Identities** > **Cross-tenant access settings** > **Organizational settings**, open the inbound access of the partner, select **Trust settings** and clear the claims you do not want to accept. Their users then do MFA in your tenant. A policy that asks them for a managed device blocks them.

**You checked an item and it is as intended:** record it in `CAInventory.AcceptedFindings`, for example `MP.CA.Inv.Identity-14|<partner tenant id>=yyyy-MM-dd`. It is valid for 365 days.

See [Manage cross-tenant access settings](https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration).

<!--- Results --->
%TestResult%
