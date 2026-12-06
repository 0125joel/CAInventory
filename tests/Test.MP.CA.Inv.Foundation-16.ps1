function Test-MpCAInvFoundation16 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-16',Title='MFA for Azure management',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='T1078.004',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-old-require-mfa-azure-mgmt',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # Windows Azure Service Management API: the same appId in every tenant (Azure portal, Entra admin center, ARM, Azure PowerShell and CLI).
        $azureManagement = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $covering = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and
            @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $azureManagement) -and
            (Test-CAInvPolicyRequiresMfa -Policy $_)
        })
        if ($covering.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No enabled policy includes all users and the Windows Azure Service Management API (directly or through All resources) and requires MFA or an authentication strength as its only grant control.' -Evidence $policies
        }
        Complete-CAInvTest -Passed $true -Summary "$($covering.Count) enabled all-users policies require MFA or an authentication strength for the Windows Azure Service Management API. Exclusions such as emergency accounts are expected and not evaluated." -Evidence $covering
    }
    catch { Complete-CAInvTest -Investigate -Summary "Azure management MFA could not be assessed: $($_.Exception.Message)" }
}
