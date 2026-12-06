function Test-MpCAInvAuth19 {
    [MaesterTest(Id='MP.CA.Inv.Auth-19',Title='Phishing-resistant MFA enforced for administrators',Product='entra',Feature='conditional-access',Area='privileged-access',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre=('T1078.004','T1111'),Control='cis-m365:5.2.2.5',Service='Graph',Tag='Auth',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $roleConfig = Read-CAInvConfig -Name 'admin-roles'
        $roleIds = Get-CAInvProperty -InputObject $roleConfig -Path 'phishingResistantRoleTemplateIds.ids' -Default $null
        $roleMap = [ordered]@{}
        foreach ($property in @($roleIds.PSObject.Properties)) { $roleMap[[string]$property.Value] = [string]$property.Name }
        if ($roleMap.Count -eq 0) { return Complete-CAInvTest -Investigate -Summary 'The role template ids in config/admin-roles.json could not be read.' }

        # A mode counts as phishing-resistant only when every method that uses it has weight 5. Anything the map
        # does not know, such as 'password' or a mode added later, fails closed.
        $methods = @((Read-CAInvConfig -Name 'method-strength-map').methods.PSObject.Properties.Value)
        $strongModes = @($methods | Where-Object { $_.weight -eq 5 -and $_.modes } | ForEach-Object { $_.modes } | Sort-Object -Unique)
        $weakModes = @($methods | Where-Object { $_.weight -lt 5 -and $_.modes } | ForEach-Object { $_.modes })
        $strongModes = @($strongModes | Where-Object { $_ -notin $weakModes })

        $builtInPhishingResistant = '00000000-0000-0000-0000-000000000004'
        $strengths = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/authenticationStrength/policies' -ApiVersion v1.0)
        $strengthIds = @($builtInPhishingResistant) + @(foreach ($strength in $strengths) {
            $combinations = @(Get-CAInvProperty -InputObject $strength -Path 'allowedCombinations' -Default @())
            if ($combinations.Count -eq 0) { continue }
            # A combination such as 'password,hardwareOath' lists every factor; one weak factor makes it phishable.
            $weak = @($combinations | Where-Object { @(([string]$_ -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -notin $strongModes }).Count -gt 0 })
            if ($weak.Count -eq 0) { [string]$strength.id }
        })

        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $qualifying = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and
                (Test-CAInvPolicyRequiresMfa -Policy $_ -PhishingResistant -StrengthIds $strengthIds) -and
                (Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @()).Count -eq 0
            })
        $uncovered = @(Get-CAInvUncoveredRoles -Policies $qualifying -RoleTemplateIds @($roleMap.Keys))
        $evidence = @($qualifying | ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName } })

        if ($uncovered.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary "All $($roleMap.Count) roles Microsoft recommends for phishing-resistant MFA are targeted by an enabled policy that requires a phishing-resistant authentication strength for all resources." -Evidence $evidence
        }
        $names = @($uncovered | ForEach-Object { $roleMap[$_] })
        Complete-CAInvTest -Passed $false -Summary "$($uncovered.Count) of $($roleMap.Count) roles are not covered by an enabled policy requiring a phishing-resistant authentication strength for all resources: $($names -join ', ')." -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Phishing-resistant MFA for administrators could not be assessed: $($_.Exception.Message)" }
}
