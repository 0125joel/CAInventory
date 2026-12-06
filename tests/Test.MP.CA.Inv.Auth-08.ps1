function Test-MpCAInvAuth08 {
    [MaesterTest(Id='MP.CA.Inv.Auth-08',Title='Registration campaign status and configuration',Product='entra',Feature='authentication-methods',Area='authentication',ResourceType='Policy',Severity='Info',Mitre='None',Service='Graph',Tag=('Auth','Wave-Users','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-mfa-registration-campaign',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CAInvRegistrationCampaign
        $enforce = Get-CAInvProperty $campaign.Raw 'enforceRegistrationAfterAllowedSnoozes'
        if ($campaign.State -eq 'enabled' -and $enforce -eq $false) {
            return Complete-CAInvTest -Passed $false -Summary 'The enabled registration campaign does not enforce registration after allowed snoozes.' -Evidence $campaign.Raw
        }
        if ($campaign.State -eq 'default') {
            return Complete-CAInvTest -Investigate -Summary 'The registration campaign is Microsoft-managed; review method, targeting and snooze behavior.' -Evidence $campaign.Raw
        }
        Complete-CAInvTest -Passed $true -Summary "Registration campaign state: $($campaign.State). This records configuration, not complete user coverage." -Evidence $campaign.Raw
    }
    catch { Complete-CAInvTest -Investigate -Summary "Registration campaign configuration could not be assessed: $($_.Exception.Message)" }
}
