function Test-MpCaiFoundation13 {
    [MaesterTest(Id='MP.CAI.Foundation-13',Title='Application and service principal population',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CaiGraph 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId')
        $applications = @(Read-CaiGraph 'applications?$select=id,appId,displayName,signInAudience')
        Complete-CaiTest -Passed $true -Summary "Inventoried $($principals.Count) service principals and $($applications.Count) app registrations. This count does not establish CA coverage."
    }
    catch { Complete-CaiTest -Investigate -Summary "The application and service principal population could not both be inventoried: $($_.Exception.Message)" }
}
