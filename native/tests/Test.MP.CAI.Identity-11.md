Reads the PIM role policy (end-user activation rules) of each role Microsoft names for phishing-resistant MFA (config/admin-roles.json) and checks whether MFA or an authentication context, and a justification, are required when activating. Gap if a role has neither MFA nor an authentication context. An authentication context needs a Conditional Access policy behind it, so that case is Review required. Without these requirements, a compromised account can activate a privileged role with no extra verification.

<!--- Results --->
%TestResult%
