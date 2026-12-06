function Test-MpCaiAuth08 {
    [MaesterTest(Id='MP.CAI.Auth-08',Title='Registration campaign status and configuration',Severity='Info',Service='Graph',Product='entra',Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $campaign = Read-CaiRegistrationCampaign
        $enforce = Get-CaiProperty $campaign.Raw 'enforceRegistrationAfterAllowedSnoozes'
        if ($campaign.State -eq 'enabled' -and $enforce -eq $false) {
            return Complete-CaiTest -Passed $false -Summary 'The enabled registration campaign does not enforce registration after allowed snoozes.' -Evidence $campaign.Raw
        }
        if ($campaign.State -eq 'default') {
            return Complete-CaiTest -Investigate -Summary 'The registration campaign is Microsoft-managed; review method, targeting and snooze behavior.' -Evidence $campaign.Raw
        }
        Complete-CaiTest -Passed $true -Summary "Registration campaign state: $($campaign.State). This records configuration, not complete user coverage." -Evidence $campaign.Raw
    }
    catch { Complete-CaiTest -Investigate -Summary "Registration campaign configuration could not be assessed: $($_.Exception.Message)" }
}
