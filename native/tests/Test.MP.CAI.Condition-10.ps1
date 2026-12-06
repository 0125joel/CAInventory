function Test-MpCaiCondition10 {
    [MaesterTest(Id='MP.CAI.Condition-10',Title='CA policy blocks legacy authentication',Severity='High',Service='Graph',Product='entra',Control=('cis-m365:5.2.2.3','cisa-scuba:MS.AAD.1.1'),Mitre=('T1078.004','T1110.003'))]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $blocking = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
            @(Get-CaiProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' -and
            @(@(Get-CaiProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in @('exchangeActiveSync', 'other') }).Count -gt 0 -and
            @(Get-CaiProperty $_ 'grantControls.builtInControls' @()) -contains 'block'
        })
        if ($blocking.Count -eq 0) {
            return Complete-CaiTest -Passed $false -Summary 'No enabled all-users blocking policy covers either Exchange ActiveSync or other legacy clients.'
        }
        $signins = @(Read-CaiSignIn)
        if ($signins.Count -eq 0) {
            return Complete-CaiTest -Investigate -Summary 'A blocking policy exists, but no sign-ins were returned to check for conflicting successful legacy traffic.' -Evidence $blocking
        }
        $legacy = @(Get-CaiSuccessfulLegacySignIn -SignIn $signins)
        if ($legacy.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$($legacy.Count) successful legacy sign-ins were observed despite a blocking policy; review exclusions and timing." -Evidence $legacy
        }
        Complete-CaiTest -Passed $true -Summary 'An enabled all-users policy blocks at least one legacy client type and no conflicting successful legacy sign-ins were observed. This does not establish coverage of both legacy types or every application.' -Evidence $blocking
    }
    catch { Complete-CaiTest -Investigate -Summary "Legacy blocking could not be assessed: $($_.Exception.Message)" }
}
