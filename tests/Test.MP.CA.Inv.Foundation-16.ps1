function Test-MpCAInvFoundation16 {
    [MaesterTest(Id='MP.CA.Inv.Foundation-16',Title='MFA for Azure management',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre='T1078.004',Service='Graph',Tag='Foundation',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-old-require-mfa-azure-mgmt',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # Windows Azure Service Management API: the same appId in every tenant (Azure portal, Entra admin center, ARM, Azure PowerShell and CLI).
        $azureManagement = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0)
        $requiring = @($policies | Where-Object {
            (Test-CAInvPolicyEnabled -Policy $_) -and (Test-CAInvPolicyModernClients -Policy $_) -and
            (Test-CAInvPolicyIncludesApplication -Policy $_ -Application $azureManagement) -and
            (Test-CAInvPolicyRequiresMfa -Policy $_)
        })
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) neither covers nor compensates.
        # Any user target qualifies as compensation for an exclusion; only an all-users policy counts as coverage.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $covering = @($qualifying | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying -and @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' })
        if ($covering.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires all users to use MFA for Azure management' -Plural 'require all users to use MFA for Azure management'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy requires MFA for Azure management for all users at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected 'An enabled policy includes all users, targets Windows Azure Service Management API (directly or through All resources), sets no risk, location, platform, client app, device filter or authentication flow condition, and requires MFA or an authentication strength as its only grant control.' -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($covering.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No enabled policy requires all users to use MFA or an authentication strength for Azure management (the Azure portal, Azure CLI, PowerShell and Resource Manager).' -Expected 'An enabled policy includes all users, targets Windows Azure Service Management API (directly or through All resources) and requires MFA or an authentication strength as its only grant control.'
        }
        $exclusions = Get-CAInvExclusionCoverage -Policies $qualifying
        if ($exclusions.Verdict -ne 'Passed') {
            return Complete-CAInvExclusionGap -Coverage $exclusions -Lead 'Not every user has to use MFA for Azure management.' -AffectedObjects $covering
        }
        $rows = if ($exclusions.Rows.Count -gt 0) { $exclusions.Rows } else { @($covering | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $covering.Count 'enabled policy' 'enabled policies') $(if ($covering.Count -eq 1) { 'requires' } else { 'require' }) all users to use MFA or an authentication strength for Azure management.$($exclusions.Note)" -Table $rows -AffectedObjects $covering -AffectedObjectType ConditionalAccess -Evidence $covering
    }
    catch { Complete-CAInvTest -Investigate -Summary "Azure management MFA could not be assessed: $($_.Exception.Message)" }
}
