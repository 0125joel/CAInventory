function Test-MpCAInvFoundation13 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-13',Title='Application and service principal population',Product='entra',Feature='applications',Area='applications',ResourceType='ServicePrincipal',Severity='Info',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CAInvGraph 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId')
        $applications = @(Read-CAInvGraph 'applications?$select=id,appId,displayName,signInAudience')
        Complete-CAInvTest -Passed $true -Summary "Inventoried $($principals.Count) service principals and $($applications.Count) app registrations. This count does not establish CA coverage."
    }
    catch { Complete-CAInvTest -Investigate -Summary "The application and service principal population could not both be inventoried: $($_.Exception.Message)" }
}
