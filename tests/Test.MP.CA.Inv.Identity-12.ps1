function Test-MpCAInvIdentity12 {
    [MaesterTest(Id='MP.CA.Inv.Identity-12',Title='Access reviews for privileged roles',Product='entra',Feature='identity-governance',Area='privileged-access',ResourceType='DirectoryRole',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Control='cis-m365:5.3.3',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-create-roles-and-resource-roles-review',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP2 -and -not $license.EntraIdGovernance) { return Complete-CAInvTest -Skipped -Summary 'Access reviews need Entra ID P2 or Entra ID Governance, and your tenant has neither.' }
        $definitions = @(Read-CAInvGraph -Uri 'identityGovernance/accessReviews/definitions' -ApiVersion v1.0)
        $reviews = @(foreach ($definition in $definitions) {
            $queries = @(Get-CAInvProperty -InputObject $definition -Path 'scope.query' -Default '') +
                @(@(Get-CAInvProperty -InputObject $definition -Path 'scope.resourceScopes' -Default @()) | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'query' -Default '' })
            if (@($queries | Where-Object { $_ -match '/roleManagement/directory/' }).Count -gt 0) { $definition }
        })
        if ($reviews.Count -gt 0) {
            $rows = @($reviews | Sort-Object displayName | ForEach-Object { [pscustomobject]@{ 'Access review' = $_.displayName; Status = ([regex]::Replace([string](Get-CAInvProperty -InputObject $_ -Path 'status' -Default ''), '(?<=[a-z])(?=[A-Z])', ' ')) } })
            return Complete-CAInvTest -Passed $true -Summary "$($reviews.Count) of $(Format-CAInvCount $definitions.Count 'access review') cover$(if ($reviews.Count -eq 1) { 's' }) directory roles." -Table $rows -Evidence $reviews
        }
        Complete-CAInvTest -Passed $false -Summary "$(if ($definitions.Count -eq 0) { 'You have no access reviews' } else { "None of your $(Format-CAInvCount $definitions.Count 'access review') covers directory roles" }), so nobody regularly confirms who still needs an admin role." -Expected 'At least one access review covers the assignments of privileged directory roles. Create one under Identity Governance, Access reviews.' -Evidence $reviews
    }
    catch { Complete-CAInvTest -Investigate -Summary "Privileged access-review data unavailable: $($_.Exception.Message)" }
}
