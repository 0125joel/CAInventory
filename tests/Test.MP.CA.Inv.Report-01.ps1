function Test-MpCAInvReport01 {
    [MaesterTest(Id='MP.CA.Inv.Report-01',Title='Rollout waves and registration report',Product='entra',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Report',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $attach = Get-MtSetting -Name 'CAInventory.AttachReport' -Default $true
        if ($attach -isnot [bool]) { throw 'CAInventory.AttachReport must be a boolean.' }
        if (-not $attach) { return Complete-CAInvTest -Skipped -Summary 'Report not attached: CAInventory.AttachReport is false.' }

        $script:CAInvReadCache = @{}
        $config = Read-CAInvConfig 'rollout-waves'
        # Under a target set the waves count its report-only policies as On. Without one nothing extra is read here.
        $targetSet = $null
        $setting = Get-CAInvTargetPolicySetting
        if (($setting.Include.Count + $setting.Exclude.Count) -gt 0) {
            $targetSet = Resolve-CAInvTargetPolicySet -Policies @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies') -Include $setting.Include -Exclude $setting.Exclude
        }
        $verdicts = @{}
        $underView = $null -ne $targetSet
        # Under a target set the checks see the policies as that set describes them, so verdicts recorded earlier
        # in the run (measured on the real states) are not reused. The view never outlives this loop.
        if ($underView) { Enable-CAInvPolicyView -TargetSet $targetSet }
        try {
            foreach ($id in (Get-CAInvRolloutCheckId -Config $config)) { $verdicts[$id] = Invoke-CAInvCheckVerdict -CheckId $id -NoReuse:$underView }
        }
        finally { Disable-CAInvPolicyView }

        $registration = Get-CAInvRegistrationReport
        $plan = Resolve-CAInvRolloutPlan -Config $config -Verdicts $verdicts -Users $registration.Readiness -UsersError $registration.UsersError
        $tenant = [string](Get-CAInvTarget).TenantId
        if (-not $tenant) { $tenant = [string](Get-MgContext -ErrorAction SilentlyContinue).TenantId }
        $meta = @{ TenantId = $tenant; GeneratedAt = [datetime]::UtcNow.ToString('o'); PackVersion = Get-CAInvPackVersion }

        Add-MtReportAttachment -Name 'CAInventory Rollout waves' -Content (New-CAInvRolloutHtml -Plan $plan -Meta $meta -TargetSet (Get-CAInvTargetSetDescription -TargetSet $targetSet))
        Add-MtReportAttachment -Name 'CAInventory Registration & methods' -Content (New-CAInvRegistrationHtml -Report $registration -Meta $meta)

        # The impact page comes last and on its own: an error there (a setting, a read, the page) must not cost the
        # other two pages. A read error still attaches the page, with the error instead of results.
        $impactText = try {
            $impactSetting = Get-CAInvImpactSetting
            $impact = Get-CAInvPolicyImpactReport -Setting $impactSetting
            Add-MtReportAttachment -Name 'CAInventory Policy impact' -Content (New-CAInvPolicyImpactHtml -Model $impact -Meta $meta)
            if ($impact.Error) { 'Policy impact: not measured, see the page.' }
            else {
                $hit = @($impact.Policies | Where-Object { $_.Status -in @('block', 'prompt') }).Count
                "Policy impact: $(Format-CAInvCount -Count @($impact.Policies).Count -Singular 'policy') in scope, $hit that (would) block or prompt in $($impactSetting.Days) days."
            }
        }
        catch { "Policy impact page not attached: $($_.Exception.Message)" }

        $gates = (@($plan.Waves) | ForEach-Object { "$($_.Name): $($_.Gate)" }) -join '; '
        $setText = if ($underView) { ' (target policy set)' } else { '' }
        return Complete-CAInvTest -Skipped -SkipReason 'Report attached (not a control).' -Summary "Rollout gates$($setText): $gates. Members: $(@($registration.Users).Count). Observed usage measured: $($registration.Matrix.Usage.Measured). $impactText"
    }
    catch { Complete-CAInvTest -Investigate -KeepOnError -Summary "The CAInventory report could not be built: $($_.Exception.Message)" }
    # The report is the last reader of the sign-ins; a session that stays open must not keep them.
    finally { Disable-CAInvPolicyView; $script:CAInvReadCache = $null; $script:CAInvCapture = $null; (Get-CAInvRunStore -Name SignIn).Clear() }
}
