function Test-MpCAInvReport01 {
    [MaesterTest(Id='MP.CA.Inv.Report-01',Title='Rollout waves and registration report',Product='entra',Feature='monitoring',Area='logging-and-detection',ResourceType='Tenant',Severity='Info',Mitre='None',Service='Graph',Tag='Report',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $attach = Get-MtSetting -Name 'CAInventory.AttachReport' -Default $true
        if ($attach -isnot [bool]) { throw 'CAInventory.AttachReport must be a boolean.' }
        if (-not $attach) { return Complete-CAInvTest -Skipped -Summary 'Report not attached: CAInventory.AttachReport is false.' -Fix (Get-CAInvSettingFix -Name 'CAInventory.AttachReport' -Example 'true' -Goal 'add the report pages again, if you want them.') }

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
        $impactError = ''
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
        catch {
            $impactError = [string]$_.Exception.Message
            "Policy impact page not attached: $impactError"
        }

        $setText = if ($underView) { ' (target policy set)' } else { '' }
        $gateText = @{ Open = 'Open'; OpenPendingManual = 'Open after you confirm by hand'; Closed = 'Closed' }
        $waveRows = @(@($plan.Waves) | ForEach-Object {
                [pscustomobject]@{
                    Wave = [string]$_.Name
                    Gate = $(if ($gateText.ContainsKey([string]$_.Gate)) { $gateText[[string]$_.Gate] } else { [string]$_.Gate })
                    'Not ready' = @($_.Conditions | Where-Object { $_.Status -notin @('Ready', 'Nothing to judge') -and -not $_.Manual } | ForEach-Object Label)
                    'Confirm by hand' = @($_.Conditions | Where-Object { $_.Manual } | ForEach-Object Label)
                }
            })
        $open = @(@($plan.Waves) | Where-Object { $_.Gate -eq 'Open' }).Count
        $pending = @(@($plan.Waves) | Where-Object { $_.Gate -eq 'OpenPendingManual' }).Count
        $pendingText = if ($pending -gt 0) { ", $pending open after you confirm by hand" } else { '' }
        $pages = if ($impactError) { '2 of the 3 report pages are attached.' } else { 'The three report pages are attached.' }
        $fix = if (-not $impactError) { 'Nothing to fix: this row adds the report pages. The Rollout waves page names the checks behind a closed wave.' }
            elseif ($impactError -like 'CAInventory.ImpactLookbackDays*') { Get-CAInvSettingFix -Name 'CAInventory.ImpactLookbackDays' -Example '14' -Goal 'add the Policy impact page with a window of 1 to 30 days.' }
            elseif ($impactError -like 'CAInventory.ImpactBlockThresholdPercent*') { Get-CAInvSettingFix -Name 'CAInventory.ImpactBlockThresholdPercent' -Example '10' -Goal 'add the Policy impact page with a threshold of 0 to 100.' }
            elseif ($impactError -like 'CAInventory.ImpactGraphOnly*') { Get-CAInvSettingFix -Name 'CAInventory.ImpactGraphOnly' -Example 'false' -Goal 'add the Policy impact page with true or false, without quotes.' }
            else {
                Format-CAInvFix -Goal 'add the Policy impact page.' -Steps @(
                    "Solve this error: $(ConvertTo-CAInvMarkdownCell $impactError)"
                    'Run the test again. If the error stays, report it at https://github.com/0125joel/CAInventory/issues.'
                )
            }
        $facts = [ordered]@{
            'Member users' = [string]@($registration.Users).Count
            'Observed method usage' = $(if ($registration.Matrix.Usage.Measured) { 'Measured.' } else { 'Not measured.' })
            'Policy impact' = ([string]$impactText -replace '^Policy impact:\s*')
        }
        $evidence = @([pscustomobject]@{ waves = @(@($plan.Waves) | ForEach-Object {
                        [pscustomobject]@{ name = $_.Name; gate = $_.Gate; conditions = @($_.Conditions | ForEach-Object { [pscustomobject]@{ label = $_.Label; status = $_.Status; manual = $_.Manual; checks = @($_.Checks | ForEach-Object { [pscustomobject]@{ checkId = $_.CheckId; status = $_.Status } }) } }) }
                    }) })
        return Complete-CAInvTest -Skipped -SkipReason 'Report attached (not a control).' -Summary "Rollout gates$($setText): $open of $(Format-CAInvCount @($plan.Waves).Count 'wave') open$pendingText. $pages" -Table $waveRows -Fact $facts -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -KeepOnError -Summary "The CAInventory report could not be built: $($_.Exception.Message)" -Fix (Format-CAInvFix -Goal 'let the report build.' -Steps @('Solve the error that the finding names.', 'Run the test again. If the error stays, report it at https://github.com/0125joel/CAInventory/issues.')) }
    # The report is the last reader of the sign-ins; a session that stays open must not keep them.
    finally { Disable-CAInvPolicyView; $script:CAInvReadCache = $null; $script:CAInvCapture = $null; (Get-CAInvRunStore -Name SignIn).Clear() }
}
