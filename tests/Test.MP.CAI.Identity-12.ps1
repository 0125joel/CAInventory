function Test-MpCaiIdentity12 {
    [MaesterTest(Id='MP.CAI.Identity-12',Title='Access reviews for privileged roles',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CaiTest -Skipped -Summary 'Access reviews require Entra ID P2 or Governance; neither capability is present.' }
        $definitions = @(Read-CaiGraph -Uri 'identityGovernance/accessReviews/definitions' -ApiVersion v1.0)
        $reviews = @(foreach ($definition in $definitions) {
            $queries = @(Get-CaiProperty -InputObject $definition -Path 'scope.query' -Default '') +
                @(@(Get-CaiProperty -InputObject $definition -Path 'scope.resourceScopes' -Default @()) | ForEach-Object { Get-CaiProperty -InputObject $_ -Path 'query' -Default '' })
            if (@($queries | Where-Object { $_ -match '/roleManagement/directory/' }).Count -gt 0) { $definition }
        })
        Complete-CaiTest -Passed ($reviews.Count -gt 0) -Summary "$($reviews.Count) of $($definitions.Count) access-review definitions target directory role management. This verifies definition presence, not execution, cadence, completion or full role coverage." -Evidence $reviews
    }
    catch { Complete-CaiTest -Investigate -Summary "Privileged access-review data unavailable: $($_.Exception.Message)" }
}
