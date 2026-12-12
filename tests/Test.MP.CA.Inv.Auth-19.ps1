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
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) neither covers nor compensates.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying -and (Test-CAInvPolicyIncludesRoles -Policy $_ -RoleTemplateIds @($roleMap.Keys) -Any) })
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires administrators to use phishing-resistant MFA' -Plural 'require administrators to use phishing-resistant MFA'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy requires phishing-resistant MFA for the administrator roles at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected 'Every one of these roles is targeted by an enabled policy that requires the Phishing-resistant MFA authentication strength for all resources and sets no risk, location, platform, client app, device filter or authentication flow condition.' -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence @($narrowed | ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName } })
        }
        $gaps = @(Get-CAInvUncoveredRoles -Policies $qualifying -RoleTemplateIds @($roleMap.Keys))
        $uncovered = @($gaps | Where-Object { -not $_.ReadError -and @($_.HolderIds).Count -eq 0 } | ForEach-Object RoleId)
        $evidence = @($qualifying | ForEach-Object { [pscustomobject]@{ Id = $_.id; Name = $_.displayName } })

        $policyRows = @($qualifying | ForEach-Object { Get-CAInvPolicyRow -Policy $_ })
        if ($uncovered.Count -eq 0) {
            # A policy that covers a role does not cover the holders who actively hold a role it excludes.
            $holderGap = Get-CAInvRoleHolderGap -Gaps $gaps -RoleMap $roleMap
            if ($holderGap.Rows.Count -gt 0) {
                return Complete-CAInvTest -Passed $false -Summary "Not every administrator has to use phishing-resistant MFA. Each enabled policy that covers $(if ($holderGap.Rows.Count -eq 1) { 'this role' } else { 'these roles' }) excludes another role that some of $(if ($holderGap.Rows.Count -eq 1) { 'its' } else { 'their' }) holders actively hold: $($holderGap.Text)." -Table $holderGap.Rows -Expected 'Every active holder of these roles is targeted by an enabled policy that requires the Phishing-resistant MFA authentication strength for all resources and does not exclude a role the holder actively holds.' -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence
            }
            # An all-users policy covers every role, but not the administrators it excludes; this check measures administrators only.
            $exclusions = Get-CAInvExclusionCoverage -Policies $qualifying -AdminRoleIds @($roleMap.Keys)
            if ($exclusions.Verdict -ne 'Passed') {
                return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Not every administrator has to use phishing-resistant MFA.' -AffectedObjects $qualifying
            }
            if ($holderGap.Unread.Count -gt 0) {
                return Complete-CAInvTest -Investigate -Summary "Every enabled policy that requires phishing-resistant MFA for $(Format-CAInvCount $holderGap.Unread.Count 'administrator role') also excludes other roles, and the active holders could not be read, so it is not known whether every administrator is covered: $($holderGap.Unread -join ', ')." -Expected 'The active role assignments can be read (roleManagement/directory/roleAssignmentScheduleInstances, permission RoleManagement.Read.Directory).' -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence
            }
            if ($exclusions.Rows.Count -gt 0) { $policyRows = $exclusions.Rows }
            return Complete-CAInvTest -Passed $true -Summary "All $(Format-CAInvCount $roleMap.Count 'administrator role') Microsoft recommends for phishing-resistant MFA are covered by an enabled policy that requires a phishing-resistant authentication strength for all resources.$($exclusions.Note)" -Table $policyRows -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence
        }
        $names = @($uncovered | ForEach-Object { $roleMap[$_] })
        $rows = @($names | ForEach-Object { [pscustomobject]@{ Role = $_; Issue = 'No enabled policy requires phishing-resistant MFA for this role' } })
        $summary = "$($uncovered.Count) of $(Format-CAInvCount $roleMap.Count 'administrator role') $(if ($uncovered.Count -eq 1) { 'is' } else { 'are' }) not covered by an enabled policy that requires phishing-resistant MFA for all resources, so a phished password and MFA code is enough to take over those accounts."
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Every one of these roles is targeted by an enabled policy that requires the Phishing-resistant MFA authentication strength for all resources.' -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Phishing-resistant MFA for administrators could not be checked: $($_.Exception.Message)" -Expected 'The Conditional Access policies, authentication strengths and role list can be read.' }
}
