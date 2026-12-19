function Test-MpCAInvFoundation13 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-13',Title='Application and service principal population',Product='entra',Feature='applications',Area='applications',ResourceType='ServicePrincipal',Severity='Info',Mitre='None',Service='Graph',Tag='Foundation',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $principals = @(Read-CAInvGraph 'servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId')
        $applications = @(Read-CAInvGraph 'applications?$select=id,appId,displayName,signInAudience')
        $rows = @(
            [pscustomobject]@{ Type = 'Service principals (enterprise applications)'; Count = $principals.Count }
            [pscustomobject]@{ Type = 'App registrations'; Count = $applications.Count }
        )
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Your tenant has $(Format-CAInvCount $principals.Count 'service principal') and $(Format-CAInvCount $applications.Count 'app registration')." -Table $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "The application and service principal population could not both be read: $($_.Exception.Message)" }
}
