function Test-MpCAInvReport01 {
    [MaesterTest(Id='MP.CA.Inv.Report-01',Title='Rollout waves and registration report',Product='entra',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',LongRunning=$true,Tag='Report',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $attach = Get-MtSetting -Name 'CAInventory.AttachReport' -Default $true
        if ($attach -isnot [bool]) { throw 'CAInventory.AttachReport must be a boolean.' }
        if (-not $attach) { return Complete-CAInvTest -Skipped -Summary 'Report not attached: CAInventory.AttachReport is false.' }

        $script:CAInvReadCache = @{}
        $config = Read-CAInvConfig 'rollout-waves'
        $verdicts = @{}
        foreach ($id in (Get-CAInvRolloutCheckId -Config $config)) { $verdicts[$id] = Invoke-CAInvCheckVerdict -CheckId $id }

        $registration = Get-CAInvRegistrationReport
        $plan = Resolve-CAInvRolloutPlan -Config $config -Verdicts $verdicts -Users $registration.Readiness -UsersError $registration.UsersError
        $tenant = [string](Get-CAInvTarget).TenantId
        if (-not $tenant) { $tenant = [string](Get-MgContext -ErrorAction SilentlyContinue).TenantId }
        $meta = @{ TenantId = $tenant; GeneratedAt = [datetime]::UtcNow.ToString('o'); PackVersion = Get-CAInvPackVersion }

        Add-MtReportAttachment -Name 'CAInventory Rollout waves' -Content (New-CAInvRolloutHtml -Plan $plan -Meta $meta)
        Add-MtReportAttachment -Name 'CAInventory Registration & methods' -Content (New-CAInvRegistrationHtml -Report $registration -Meta $meta)

        $gates = (@($plan.Waves) | ForEach-Object { "$($_.Name): $($_.Gate)" }) -join '; '
        return Complete-CAInvTest -Skipped -SkipReason 'Report attached (not a control).' -Summary "Rollout gates: $gates. Members: $(@($registration.Users).Count). Observed usage measured: $($registration.Matrix.Usage.Measured)."
    }
    catch { Complete-CAInvTest -Investigate -Summary "The CAInventory report could not be built: $($_.Exception.Message)" }
    finally { $script:CAInvReadCache = $null; $script:CAInvCapture = $null }
}
