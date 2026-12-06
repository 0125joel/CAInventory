function Test-MpCAInvIdentity17 {
    [MaesterTest(Id='MP.CA.Inv.Identity-17',Title='Workload identity population',Product='entra',Feature='applications',Area='applications',ResourceType='ServicePrincipal',Severity='Info',Mitre='None',Service='Graph',Tag='Identity',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CAInvGraph 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId')
        if ($principals.Count -eq 0) { return Complete-CAInvTest -Investigate -Summary 'No service principals were returned; workload population availability is not established.' }
        $managed = @($principals | Where-Object { $_.servicePrincipalType -eq 'ManagedIdentity' })
        $applications = @($principals | Where-Object { $_.servicePrincipalType -eq 'Application' })
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($managed.Count) managed identities and $($applications.Count) application service principals; this does not establish workload CA coverage."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Workload identities could not be inventoried: $($_.Exception.Message)" }
}
