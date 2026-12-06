function Test-MpCAInvAuth04 {
    [MaesterTest(Id='MP.CA.Inv.Auth-04',Title='Authentication strengths',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-strengths',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $strengths = @(Read-CAInvGraph 'identity/conditionalAccess/authenticationStrength/policies')
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        if ($strengths.Count -eq 0) { return Complete-CAInvTest -Skipped -Summary 'No authentication strengths were returned to inventory.' }
        $references = @($policies | ForEach-Object { Get-CAInvProperty $_ 'grantControls.authenticationStrength.id' '' })
        $evidence = @(foreach ($strength in $strengths) {
            [pscustomobject]@{
                Id = $strength.id
                Name = $strength.displayName
                PolicyType = $strength.policyType
                AllowedCombinations = @(Get-CAInvProperty $strength 'allowedCombinations' @())
                Referenced = $strength.id -in $references
            }
        })
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($strengths.Count) authentication strengths. References include all policy states and do not establish enforcement." -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Authentication strengths could not be inventoried: $($_.Exception.Message)" }
}
