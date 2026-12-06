function Test-MpCaiCondition04 {
    [MaesterTest(Id='MP.CAI.Condition-04',Title='Token Protection enforced',Severity='Medium',Service='Graph',Product='entra',Control=('cis-m365:5.2.2.16','nist-800-53-r5:SC-23'),Mitre='T1550.004')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph 'identity/conditionalAccess/policies')
        $carries = @($policies | Where-Object { $null -ne (Get-CaiProperty $_ 'sessionControls.secureSignInSession') })
        if ($carries.Count -eq 0) {
            $beta = @(Read-CaiGraph 'identity/conditionalAccess/policies' -ApiVersion beta)
            if ($policies.Count -gt 0 -and $beta.Count -eq 0) {
                return Complete-CaiTest -Investigate -Summary 'The v1.0 policies do not expose token protection and the beta policy set is empty.'
            }
            $policies = $beta
        }
        $enabled = @($policies | Where-Object {
            $_.state -eq 'enabled' -and (Get-CaiProperty $_ 'sessionControls.secureSignInSession.isEnabled' $false)
        })
        Complete-CaiTest -Passed ($enabled.Count -gt 0) `
            -Summary "$($enabled.Count) enabled policies use token protection; this does not prove complete user, client or application coverage." -Evidence $enabled
    }
    catch { Complete-CaiTest -Investigate -Summary "Token protection could not be assessed: $($_.Exception.Message)" }
}
