function Test-MpCAInvIdentity22 {
    [MaesterTest(Id='MP.CA.Inv.Identity-22',Title='Security info registration protected',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Low',Mitre='T1098.005',Service='Graph',Tag='Identity',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-security-info-registration',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $registration = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeUserActions' -Default @()) -contains 'urn:user:registersecurityinfo'
        })
        $protecting = [System.Collections.Generic.List[object]]::new()
        $partial = [System.Collections.Generic.List[object]]::new()
        foreach ($policy in $registration) {
            $controls = @(Get-CAInvProperty -InputObject $policy -Path 'grantControls.builtInControls' -Default @())
            $operator = Get-CAInvProperty -InputObject $policy -Path 'grantControls.operator' -Default 'AND'
            # A device control counts only when no non-device control is an alternative to it.
            $device = ($controls -contains 'compliantDevice' -or $controls -contains 'domainJoinedDevice') -and
                -not ($operator -eq 'OR' -and @($controls | Where-Object { $_ -notin @('compliantDevice', 'domainJoinedDevice') }).Count -gt 0)
            if (-not ((Test-CAInvPolicyRequiresMfa -Policy $policy) -or (Test-CAInvPolicyBlocks -Policy $policy) -or $device)) { continue }
            # A trusted-location exclusion is the usual design, so locations do not narrow here; users and risk do.
            $allUsers = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.users.includeUsers' -Default @()) -contains 'All'
            $narrowed = @(Get-CAInvProperty -InputObject $policy -Path 'conditions.signInRiskLevels' -Default @()).Count -gt 0 -or
                @(Get-CAInvProperty -InputObject $policy -Path 'conditions.userRiskLevels' -Default @()).Count -gt 0
            if ($allUsers -and -not $narrowed) { $protecting.Add($policy) } else { $partial.Add($policy) }
        }
        if ($protecting.Count -gt 0) {
            return Complete-CAInvTest -Passed $true -Summary "$($protecting.Count) enabled policies require MFA, an authentication strength, a compliant device or a block for the register-security-information user action for all users. Location exclusions and grant details were not evaluated." -Evidence $protecting
        }
        if ($partial.Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy protects the register-security-information user action for all users. $($partial.Count) enabled policies cover a subset of users or risk levels only." -Evidence $partial
        }
        $summary = if ($registration.Count -gt 0) { "$($registration.Count) enabled policies target the register-security-information user action but none requires MFA, a compliant device or a block." }
            else { "No enabled policy targets the register-security-information user action among $($policies.Count) policies. Report-only and disabled policies do not count." }
        Complete-CAInvTest -Passed $false -Summary $summary -Evidence $registration
    }
    catch { Complete-CAInvTest -Investigate -Summary "Security info registration protection could not be assessed: $($_.Exception.Message)" }
}
