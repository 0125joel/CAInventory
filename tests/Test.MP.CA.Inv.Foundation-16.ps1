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
        # A policy that applies to only part of the sign-ins (risk, location, platform and so on) does not count.
        # Which users a policy targets does not matter here: every enabled user must end up covered.
        $qualifying = @($requiring | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_).Count -eq 0 })
        $narrowed = @($requiring | Where-Object { $_ -notin $qualifying })
        $expected = 'Every enabled user is included, and not excluded, by an enabled policy that targets Windows Azure Service Management API (directly or through All resources), sets no risk, location, platform, client app, device filter or authentication flow condition, and requires MFA or an authentication strength as its only grant control. Only configured emergency accounts and Directory Synchronization Accounts may be left out.'
        if ($qualifying.Count -eq 0 -and $narrowed.Count -gt 0) {
            $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Singular 'requires MFA for Azure management' -Plural 'require MFA for Azure management'
            return Complete-CAInvTest -Passed $false -Summary "No enabled policy requires MFA for Azure management at every sign-in. $($finding.Summary)" -Table $finding.Rows -Expected $expected -AffectedObjects $narrowed -AffectedObjectType ConditionalAccess -Evidence $narrowed
        }
        if ($qualifying.Count -eq 0) {
            return Complete-CAInvTest -Passed $false -Summary 'No enabled policy requires MFA or an authentication strength for Azure management (the Azure portal, Azure CLI, PowerShell and Resource Manager).' -Expected $expected
        }
        $coverage = Get-CAInvUserCoverage -Policies $qualifying -Users @(Get-CAInvCoverageUser) -Narrowed $narrowed
        if ($coverage.Verdict -ne 'Passed') {
            return Complete-CAInvUserCoverage -Coverage $coverage -Lead 'Not every user has to use MFA for Azure management.' -Expected $expected -AffectedObjects $qualifying
        }
        $rows = if ($coverage.Rows.Count -gt 0) { $coverage.Rows } else { @($qualifying | Sort-Object displayName | ForEach-Object { Get-CAInvPolicyRow -Policy $_ }) }
        Complete-CAInvTest -Passed $true -Summary "Every user has to use MFA or an authentication strength for Azure management, through $(Format-CAInvCount $qualifying.Count 'enabled policy' 'enabled policies').$($coverage.Note)" -Table $rows -AffectedObjects $qualifying -AffectedObjectType ConditionalAccess -Evidence $qualifying
    }
    catch { Complete-CAInvTest -Investigate -Summary "Azure management MFA could not be assessed: $($_.Exception.Message)" }
}
