function Test-MpCAInvIdentity13 {
    [MaesterTest(Id='MP.CA.Inv.Identity-13',Title='Protected actions on CA management',Product='entra',Feature='roles',Area='privileged-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/protected-actions-overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP1) { return Complete-CAInvTest -Skipped -Summary 'Protected actions require Entra ID P1; this capability is absent.' }
        $actions = @(Read-CAInvGraph -Uri 'roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions?$select=id,actionVerb,authenticationContextId,isAuthenticationContextSettable' -ApiVersion beta)
        $caActions = @($actions | Where-Object { $_.id -match 'conditionalAccessPolicies' })
        $settable = @($caActions | Where-Object { $_.isAuthenticationContextSettable -eq $true })
        if ($caActions.Count -eq 0 -or $settable.Count -eq 0) { throw 'No attachable CA resource actions returned; API shape or access may have changed.' }
        $protected = @($settable | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.authenticationContextId) })
        if ($protected.Count -ne $settable.Count) {
            return Complete-CAInvTest -Passed $false -Summary "$($protected.Count) of $($settable.Count) attachable CA management actions have an authentication context. Microsoft recommends protecting CA management with a protected action." -Evidence $settable
        }
        Complete-CAInvTest -Passed $true -Summary 'Every attachable CA-management action has an authentication context. This verifies links only: manually confirm the backing CA policy is enabled, satisfiable and excludes emergency accounts.' -Evidence $settable
    }
    catch { Complete-CAInvTest -Investigate -Summary "Protected-action data unavailable: $($_.Exception.Message)" }
}
