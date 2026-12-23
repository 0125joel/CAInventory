Microsoft's global banned password list applies to every tenant and cannot be turned off. What a tenant chooses is the custom list: your own brand, product and location names, which attackers try first and the global list does not know. This check passes when that list is enforced and holds at least one term (CIS Microsoft 365 5.2.3.2). Only the number of terms is shown, not the terms.

**Review question:** Is the banned password list set up the way you want?

**How to read the result**
- **Passed:** Enforce custom list is on and the list holds at least one term.
- **Failed:** No Password Rule Settings exist, Enforce custom list is off, or the list is empty. Only the global list applies then.
- **Skipped:** More than one Password Rule Settings object exists, or a value could not be parsed. Also when the settings could not be read.

**Needs:** Graph beta `settings` (Password Rule Settings template `5cf42378-d67d-4f36-ba46-e8b86229381d`; `EnableBannedPasswordCheck` is the custom list toggle, default true); optional setting `CAInventory.TenantId`. The custom list needs Entra ID P1.

**Not proven:** whether the terms are the right ones for your organization. On-premises password protection (the AD DS agent) is not checked.

## How to fix

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **Authentication methods** > **Password protection**.
2. Set **Enforce custom list** to **Yes**.
3. Add the words attackers try first for you: brand, product, place and building names, and common abbreviations. Each term has 4 to 16 characters, and the list holds at most 1000.
4. Save. The list counts for new passwords; passwords that exist now do not change.

You do not have to add variants such as a zero instead of an o: Microsoft recognizes those.

See [Configure custom banned passwords](https://learn.microsoft.com/en-us/entra/identity/authentication/tutorial-configure-custom-password-protection).

<!--- Results --->
%TestResult%
