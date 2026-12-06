function Test-MpCaiAuth04 {
    [MaesterTest(Id='MP.CAI.Auth-04',Title='Authentication strengths',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $strengths = @(Read-CaiGraph 'identity/conditionalAccess/authenticationStrength/policies')
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        if ($strengths.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No authentication strengths were returned to inventory.' }
        $references = @($policies | ForEach-Object { Get-CaiProperty $_ 'grantControls.authenticationStrength.id' '' })
        $evidence = @(foreach ($strength in $strengths) {
            [pscustomobject]@{
                Id = $strength.id
                Name = $strength.displayName
                PolicyType = $strength.policyType
                AllowedCombinations = @(Get-CaiProperty $strength 'allowedCombinations' @())
                Referenced = $strength.id -in $references
            }
        })
        Complete-CaiTest -Passed $true -Summary "Inventoried $($strengths.Count) authentication strengths. References include all policy states and do not establish enforcement." -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Authentication strengths could not be inventoried: $($_.Exception.Message)" }
}
