function Test-MpCAInvIdentity13 {
    [MaesterTest(Id='MP.CA.Inv.Identity-13',Title='Protected actions on CA management',Product='entra',Feature='roles',Area='privileged-access',ResourceType='Tenant',Severity='Medium',UserImpact='Low',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/protected-actions-overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.EntraIdP1) { return Complete-CAInvTest -Skipped -Summary 'Protected actions need Entra ID P1, and your tenant does not have it.' }
        $actions = @(Read-CAInvGraph -Uri 'roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions?$select=id,actionVerb,authenticationContextId,isAuthenticationContextSettable' -ApiVersion beta)
        $caActions = @($actions | Where-Object { $_.id -match 'conditionalAccessPolicies' })
        $settable = @($caActions | Where-Object { $_.isAuthenticationContextSettable -eq $true })
        if ($caActions.Count -eq 0 -or $settable.Count -eq 0) { throw 'No attachable CA resource actions returned; API shape or access may have changed.' }
        $protected = @($settable | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.authenticationContextId) })
        if ($protected.Count -ne $settable.Count) {
            $rows = @($settable | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.authenticationContextId) } | ForEach-Object { [pscustomobject]@{ Action = $_.id; 'Authentication context' = 'None' } })
            return Complete-CAInvTest -Passed $false -Summary "$($settable.Count - $protected.Count) of $(Format-CAInvCount $settable.Count 'Conditional Access management action') $(if (($settable.Count - $protected.Count) -eq 1) { 'has' } else { 'have' }) no authentication context, so changes to Conditional Access need no extra verification." -Table $rows -Expected 'Every Conditional Access management action that can be protected has an authentication context, backed by an enabled Conditional Access policy. Set this under Protected actions in Entra.' -Evidence $settable
        }
        $rows = @($settable | ForEach-Object { [pscustomobject]@{ Action = $_.id; 'Authentication context' = $_.authenticationContextId } })
        Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $settable.Count 'Conditional Access management action') $(if ($settable.Count -eq 1) { 'is' } else { 'are' }) protected with an authentication context." -Table $rows -Evidence $settable
    }
    catch { Complete-CAInvTest -Investigate -Summary "Protected-action data unavailable: $($_.Exception.Message)" }
}
