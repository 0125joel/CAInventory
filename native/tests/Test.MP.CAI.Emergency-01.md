Checks whether there are at least two emergency access accounts. Those prevent you from locking yourself out if a CA migration goes wrong. Microsoft recommends two, cloud-only, each with a phishing-resistant method that differs from what regular admins use: a passkey (FIDO2) is the recommended choice, certificate-based authentication the alternative if a PKI is already in place. An emergency account is therefore not exempt from verification; it must be able to sign in itself once mandatory MFA enforcement applies (Emergency-07 checks that registration itself). Note: break-glass cannot be reliably auto-detected, so only accounts you explicitly name (via -EmergencyAccountUpn or -EmergencyAccountId) or that match a break-glass name pattern get a hard verdict. A cloud-only admin is shown at most as a candidate, not labeled as break-glass.

**Review question:** Are these all the emergency accounts, or is one missing?

<!--- Results --->
%TestResult%
