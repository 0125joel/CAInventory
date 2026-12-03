Measures per user whether legacy per-user MFA is still on (Enabled/Enforced) via the beta property perUserMfaState. Per-user MFA clashes with CA-enforced MFA and produces double prompts, so this should be off before Conditional Access takes over MFA enforcement. The accounts still set to it are named in the finding. If the measurement fails, the check becomes Not assessed with the portal as the fallback route.

**Review question:** Can the legacy per-user MFA policy be turned off?

<!--- Results --->
%TestResult%
