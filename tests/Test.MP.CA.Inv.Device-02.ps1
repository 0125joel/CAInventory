function Test-MpCAInvDevice02 {
    [MaesterTest(Id='MP.CA.Inv.Device-02',Title='Compliance policy per platform',Product='intune',Feature='device-compliance',Area='devices',ResourceType='Policy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag=('Device','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/intune/device-security/compliance/overview',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $license = Get-CAInvLicense
        if (-not $license.IntunePlan1) { return Complete-CAInvTest -Skipped -Summary 'Intune Plan 1 capability was not detected.' }
        $coverage = Read-CAInvComplianceByPlatform
        $platforms = @('Windows', 'iOS', 'Android', 'macOS')
        $missing = @($platforms | Where-Object { -not $coverage[$_] })
        $rows = @($platforms | ForEach-Object { [pscustomobject]@{ Platform = $_; 'Assigned compliance policy' = $(if ($coverage[$_]) { 'Yes' } else { 'None' }) } })
        if ($missing.Count -eq 0) {
            return Complete-CAInvTest -Passed $true -Summary 'Windows, iOS, Android and macOS each have an assigned compliance policy.' -Table $rows -Evidence $rows
        }
        $summary = "$($missing -join ' and ') $(if ($missing.Count -eq 1) { 'has' } else { 'have' }) no assigned compliance policy, so a 'require compliant device' grant cannot be met there."
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected 'Windows, iOS, Android and macOS each have at least one compliance policy assigned to users or devices.' -Evidence $rows
    }
    catch { Complete-CAInvTest -Investigate -Summary "Compliance policies could not be assessed: $($_.Exception.Message)" }
}
