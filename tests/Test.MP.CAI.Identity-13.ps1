function Test-MpCaiIdentity13 {
    [MaesterTest(Id='MP.CAI.Identity-13',Title='Protected actions on CA management',Severity='Medium',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CaiLicense
        if (-not $license.EntraIdP1) { return Complete-CaiTest -Skipped -Summary 'Protected actions require Entra ID P1; this capability is absent.' }
        $actions = @(Read-CaiGraph -Uri 'roleManagement/directory/resourceNamespaces/microsoft.directory/resourceActions?$select=id,actionVerb,authenticationContextId,isAuthenticationContextSettable' -ApiVersion beta)
        $caActions = @($actions | Where-Object { $_.id -match 'conditionalAccessPolicies' })
        $settable = @($caActions | Where-Object { $_.isAuthenticationContextSettable -eq $true })
        if ($caActions.Count -eq 0 -or $settable.Count -eq 0) { throw 'No attachable CA resource actions returned; API shape or access may have changed.' }
        $protected = @($settable | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.authenticationContextId) })
        if ($protected.Count -ne $settable.Count) {
            return Complete-CaiTest -Passed $false -Summary "$($protected.Count) of $($settable.Count) attachable CA management actions have an authentication context. Microsoft recommends protecting CA management with a protected action." -Evidence $settable
        }
        Complete-CaiTest -Passed $true -Summary 'Every attachable CA-management action has an authentication context. This verifies links only: manually confirm the backing CA policy is enabled, satisfiable and excludes emergency accounts.' -Evidence $settable
    }
    catch { Complete-CaiTest -Investigate -Summary "Protected-action data unavailable: $($_.Exception.Message)" }
}
