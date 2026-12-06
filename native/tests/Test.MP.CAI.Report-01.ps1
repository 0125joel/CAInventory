function Test-MpCaiReport01 {
    [MaesterTest(Id='MP.CAI.Report-01',Title='Rollout waves and registration report',Severity='Info',Service='Graph',Product='entra',LongRunning=$true,Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $attach = Get-MtSetting -Name 'CAInventory.AttachReport' -Default $true
        if ($attach -isnot [bool]) { throw 'CAInventory.AttachReport must be a boolean.' }
        if (-not $attach) { return Complete-CaiTest -Skipped -Summary 'Report not attached: CAInventory.AttachReport is false.' }

        $script:CaiReadCache = @{}
        $config = Read-CaiConfig 'rollout-waves'
        $verdicts = @{}
        foreach ($id in (Get-CaiRolloutCheckId -Config $config)) { $verdicts[$id] = Invoke-CaiCheckVerdict -CheckId $id }

        $registration = Get-CaiRegistrationReport
        $plan = Resolve-CaiRolloutPlan -Config $config -Verdicts $verdicts -Users $registration.Readiness -UsersError $registration.UsersError
        $tenant = [string](Get-CaiTarget).TenantId
        if (-not $tenant) { $tenant = [string](Get-MgContext -ErrorAction SilentlyContinue).TenantId }
        $meta = @{ TenantId = $tenant; GeneratedAt = [datetime]::UtcNow.ToString('o'); PackVersion = Get-CaiPackVersion }

        Add-MtReportAttachment -Name 'CAI Rollout waves' -Content (New-CaiRolloutHtml -Plan $plan -Meta $meta)
        Add-MtReportAttachment -Name 'CAI Registration & methods' -Content (New-CaiRegistrationHtml -Report $registration -Meta $meta)

        $gates = (@($plan.Waves) | ForEach-Object { "$($_.Name): $($_.Gate)" }) -join '; '
        return Complete-CaiTest -Skipped -SkipReason 'Report attached (not a control).' -Summary "Rollout gates: $gates. Members: $(@($registration.Users).Count). Observed usage measured: $($registration.Matrix.Usage.Measured)."
    }
    catch { Complete-CaiTest -Investigate -Summary "The CAInventory report could not be built: $($_.Exception.Message)" }
    finally { $script:CaiReadCache = $null; $script:CaiCapture = $null }
}
