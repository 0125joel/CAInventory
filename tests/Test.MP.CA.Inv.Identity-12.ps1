function Test-MpCAInvIdentity12 {
    [MaesterTest(Id='MP.CA.Inv.Identity-12',Title='Access reviews for privileged roles',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CAInvTest -Skipped -Summary 'Access reviews require Entra ID P2 or Governance; neither capability is present.' }
        $definitions = @(Read-CAInvGraph -Uri 'identityGovernance/accessReviews/definitions' -ApiVersion v1.0)
        $reviews = @(foreach ($definition in $definitions) {
            $queries = @(Get-CAInvProperty -InputObject $definition -Path 'scope.query' -Default '') +
                @(@(Get-CAInvProperty -InputObject $definition -Path 'scope.resourceScopes' -Default @()) | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'query' -Default '' })
            if (@($queries | Where-Object { $_ -match '/roleManagement/directory/' }).Count -gt 0) { $definition }
        })
        Complete-CAInvTest -Passed ($reviews.Count -gt 0) -Summary "$($reviews.Count) of $($definitions.Count) access-review definitions target directory role management. This verifies definition presence, not execution, cadence, completion or full role coverage." -Evidence $reviews
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged access-review data unavailable: $($_.Exception.Message)" }
}
