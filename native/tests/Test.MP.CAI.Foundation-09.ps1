function Test-MpCaiFoundation09 {
    [MaesterTest(Id='MP.CAI.Foundation-09',Title='Baseline MFA policy for all users',Severity='High',Service='Graph',Product='entra',Control=('cis-m365:5.2.2.2','cisa-scuba:MS.AAD.3.2'),Mitre=('T1078.004','T1110'))]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CaiGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $baseline = @(foreach ($policy in $policies) {
            $users = @(Get-CaiProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
            $controls = @(Get-CaiProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $strength = [bool](Get-CaiProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            $operator = Get-CaiProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            $controlCount = $controls.Count + [int]$strength
            if ($policy.state -eq 'enabled' -and $users -contains 'All' -and
                ($controls -contains 'mfa' -or $strength) -and ($operator -ne 'OR' -or $controlCount -le 1)) {
                $policy
            }
        })
        Complete-CaiTest -Passed ($baseline.Count -gt 0) -Summary "$($baseline.Count) enabled all-users policies enforce MFA or an authentication strength; an OR alternative must not bypass MFA." -Evidence $baseline
    }
    catch {
        Complete-CaiTest -Investigate -Summary "Could not read baseline MFA policy data: $($_.Exception.Message)"
    }
}
