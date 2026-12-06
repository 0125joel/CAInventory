function Test-MpCaiIdentity17 {
    [MaesterTest(Id='MP.CAI.Identity-17',Title='Workload identity population',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CaiGraph 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId')
        if ($principals.Count -eq 0) { return Complete-CaiTest -Investigate -Summary 'No service principals were returned; workload population availability is not established.' }
        $managed = @($principals | Where-Object { $_.servicePrincipalType -eq 'ManagedIdentity' })
        $applications = @($principals | Where-Object { $_.servicePrincipalType -eq 'Application' })
        Complete-CaiTest -Passed $true -Summary "Inventoried $($managed.Count) managed identities and $($applications.Count) application service principals; this does not establish workload CA coverage."
    }
    catch { Complete-CaiTest -Investigate -Summary "Workload identities could not be inventoried: $($_.Exception.Message)" }
}
