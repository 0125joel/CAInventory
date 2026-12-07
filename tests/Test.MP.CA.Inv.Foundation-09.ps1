function Test-MpCAInvFoundation09 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-09',Title='Baseline MFA policy for all users',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='High',ImplementationCost='Medium',Mitre=('T1078.004','T1110'),Control=('cis-m365:5.2.2.2','cisa-scuba:MS.AAD.3.2'),Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $baseline = @(foreach ($policy in $policies) {
            $users = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @())
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $strength = [bool](Get-CAInvProperty -InputObject $policy -Path 'grantControls.authenticationStrength.id' -Default '')
            $operator = Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            $controlCount = $controls.Count + [int]$strength
            if ($policy.state -eq 'enabled' -and $users -contains 'All' -and
                ($controls -contains 'mfa' -or $strength) -and ($operator -ne 'OR' -or $controlCount -le 1)) {
                $policy
            }
        })
        if ($baseline.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No enabled policy includes all users and requires MFA or an authentication strength, so there is no MFA baseline.' -Expected 'An enabled policy includes all users and requires MFA or an authentication strength, without an OR alternative that skips it.'
        }
        $rows = @($baseline | Sort-Object displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Requires = if (Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '') { 'Authentication strength' } else { 'MFA' } }
        })
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $baseline.Count 'enabled policy' 'enabled policies') $(if ($baseline.Count -eq 1) { 'includes' } else { 'include' }) all users and $(if ($baseline.Count -eq 1) { 'requires' } else { 'require' }) MFA or an authentication strength." -Table $rows -AffectedObjects $baseline -AffectedObjectType ConditionalAccess -Evidence $baseline
    }
    catch {
        Complete-CAInvTest -Investigate -Summary "Could not read baseline MFA policy data: $($_.Exception.Message)"
    }
}
