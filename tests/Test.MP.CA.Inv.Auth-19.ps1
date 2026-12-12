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
        if ($roleMap.Count -eq 0) { return Complete-CAInvTest -Investigate -Summary 'The administrator roles in config/admin-roles.json could not be read.' -Expected 'The role list in config/admin-roles.json is readable.' }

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
        $requiring = @($policies | Where-Object {
                (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and
                (Test-CAInvPolicyRequiresMfa -Policy $_ -PhishingResistant -StrengthIds $strengthIds) -and
                (Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @()).Count -eq 0
            })
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) does not count.
        # Which users a policy targets does not matter: every active holder of these roles must end up covered.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        $expected = 'Every enabled user who actively holds one of these roles is included, and not excluded, by an enabled policy that requires the Phishing-resistant MFA authentication strength (or a custom strength with only phishing-resistant methods) for all resources and sets no risk, location, platform, client app, device filter or authentication flow condition. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires phishing-resistant MFA' -Plural 'require phishing-resistant MFA'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy requires phishing-resistant MFA at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence @($narrowed | ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName } })
        }
        if ($qualifying.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No enabled policy requires phishing-resistant MFA for all resources, so a phished password and MFA code is enough to take over an administrator account.' -Expected $expected
        }
        $evidence = @($qualifying | ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName } })
        $holders = Get-CAInvRoleHolderUser -RoleMap $roleMap
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users $holders.Users -Narrowed $narrowed -Roles $holders.Roles
        $unreadText = if ($holders.Unread.Count -gt 0) { " The active holders of $(Format-CAInvCount $holders.Unread.Count 'administrator role') could not be read, so it is not known whether they are covered: $($holders.Unread -join ', ')." } else { '' }
        if ($coverage.Verdict -ne 'Passed') {
            $roles = @($coverage.Uncovered | ForEach-Object { $holders.Roles[$_.Id] -split ', ' } | Where-Object { $_ } | Sort-Object -Unique)
            $roleText = if ($roles.Count -gt 0) { " Roles with uncovered holders: $($roles -join ', ')." } else { '' }
            $coverage.Summary = "$($coverage.Summary)$roleText$unreadText"
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every administrator has to use phishing-resistant MFA.' -Expected $expected -AffectedObjects $qualifying
        }
        if ($holders.Unread.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary "Every administrator that could be read has to use phishing-resistant MFA.$unreadText" -Table $coverage.Rows -Expected 'The active role assignments can be read (roleManagement/directory/roleAssignmentScheduleInstances, permission RoleManagement.Read.Directory).' -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
        Complete-CAInvTest -Passed $true -Summary "Every active holder of the $(Format-CAInvCount $roleMap.Count 'administrator role') Microsoft recommends for phishing-resistant MFA has to use a phishing-resistant authentication strength for all resources, through $(Format-CAInvCount $qualifying.Count 'enabled policy' 'enabled policies').$($coverage.Note)" -Table $rows -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Phishing-resistant MFA for administrators could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies, authentication strengths and role list can be read.' }
}
