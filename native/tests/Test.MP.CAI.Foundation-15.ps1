function Test-MpCaiFoundation15 {
    [MaesterTest(Id='MP.CAI.Foundation-15',Title='Terms of Use and authentication context',Severity='Medium',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $agreements = @(Read-CaiGraph -Uri 'identityGovernance/termsOfUse/agreements' -ApiVersion v1.0)
        $contexts = @(Read-CaiGraph -Uri 'identity/conditionalAccess/authenticationContextClassReferences' -ApiVersion v1.0)
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $missing = @(foreach ($policy in $policies) {
            foreach ($id in @(Get-CaiProperty -InputObject $policy -Path 'grantControls.termsOfUse' -Default @())) {
                if ($id -and $id -notin @($agreements.id)) { [pscustomobject]@{ Policy=$policy.displayName; Reference=$id; Type='TermsOfUse' } }
            }
            foreach ($id in @(Get-CaiProperty -InputObject $policy -Path 'conditions.applications.includeAuthenticationContextClassReferences' -Default @())) {
                if ($id -and $id -notin @($contexts.id)) { [pscustomobject]@{ Policy=$policy.displayName; Reference=$id; Type='AuthenticationContext' } }
            }
        })
        $evidence = @([pscustomobject]@{ Agreements=$agreements; AuthenticationContexts=$contexts; MissingReferences=$missing })
        Complete-CaiTest -Passed ($missing.Count -eq 0) -Summary "$($agreements.Count) Terms of Use agreements and $($contexts.Count) authentication contexts inventoried; $($missing.Count) missing CA references across all policy states. Publication is inventory only, not enforcement validation." -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Agreement/context reference data unavailable: $($_.Exception.Message)" }
}
