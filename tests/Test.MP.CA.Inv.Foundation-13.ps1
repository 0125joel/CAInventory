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
        $evidence = @([pscustomobject]@{ first500ServicePrincipals = @($principals | Select-Object -First 500); first500Applications = @($applications | Select-Object -First 500) })
        Complete-CAInvTest -Skipped -SkipReason 'Inventory, not a control.' -Summary "Your tenant has $(Format-CAInvCount $principals.Count 'service principal') and $(Format-CAInvCount $applications.Count 'app registration')." -Table $rows -Evidence $evidence -Fix 'Nothing to fix: this check only lists. `MP.CA.Inv.Foundation-12` shows which apps are left out of a policy.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "The application and service principal population could not both be read: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission 'Application.Read.All') }
}
