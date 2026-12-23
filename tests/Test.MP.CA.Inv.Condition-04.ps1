function Test-MpCAInvCondition04 {
    [MaesterTest(Id='MP.CA.Inv.Condition-04',Title='Token Protection enforced',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1550.004',Control=('cis-m365:5.2.2.16','nist-800-53-r5:SC-23'),Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $carries = @($policies | Where-Object { $null -ne (Get-CAInvProperty $_ 'sessionControls.secureSignInSession') })
        if ($carries.Count -eq 0) {
            $beta = @(Read-CAInvGraph 'identity/conditionalAccess/policies' -ApiVersion beta)
            if ($policies.Count -gt 0 -and $beta.Count -eq 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'Policies not returned' -Summary 'Token protection could not be read: the policy list returned no policies in the beta version of Graph, which is where token protection is shown.'
            }
            $policies = $beta
        }
        $withTokenProtection = @($policies | Where-Object { Get-CAInvProperty $_ 'sessionControls.secureSignInSession.isEnabled' $false })
        $enabled = @($withTokenProtection | Where-Object { $_.state -eq 'enabled' })
        # Microsoft's deployment guide for Windows names these three apps. Office365 is the group that holds them.
        $apps = @(
            [pscustomobject]@{ Name = 'Exchange Online'; Id = '00000002-0000-0ff1-ce00-000000000000' }
            [pscustomobject]@{ Name = 'SharePoint Online'; Id = '00000003-0000-0ff1-ce00-000000000000' }
            [pscustomobject]@{ Name = 'Teams'; Id = 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe' }
        )
        function Get-Limit($Policy) { Get-CAInvPolicyNarrowing -Policy $Policy -Allow Platforms, ClientApps, DeviceFilter | ForEach-Object Label }
        function Get-CoveredApp($Policy) {
            # Which users a policy targets is not judged (Microsoft advises a pilot group), only that it targets somebody.
            if ((Get-CAInvPolicyReachesNobody -Policy $Policy -People) -eq 'Yes') { return @() }
            # Learn's own recipe limits the policy to Windows and to desktop apps, and excludes devices with a filter. Any other condition leaves sign-ins without it.
            if (@(Get-Limit $Policy).Count -gt 0) { return @() }
            @($apps | Where-Object { Test-CAInvPolicyIncludesApplication -Policy $Policy -Application $_.Id })
        }
        function Join-Name($Names) { if ($Names.Count -le 1) { $Names -join '' } else { "$(@($Names | Select-Object -SkipLast 1) -join ', ') and $($Names[-1])" } }
        $covered = @{}
        foreach ($policy in $enabled) { $covered[[string]$policy.id] = @(Get-CoveredApp $policy) }
        $rows = @($withTokenProtection | Sort-Object @{ Expression = { $_.state -ne 'enabled' } }, displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $names = @(Get-CoveredApp $_ | ForEach-Object { $_.Name })
            $reach = Get-CAInvPolicyReachesNobody -Policy $_ -People
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Token protection for' = $(if ($names.Count -gt 0) { "$($names -join ', ')$(if ($reach -eq 'Unknown') { ' (not known whether the policy applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged)' })" } elseif ($reach -eq 'Yes') { 'Nobody: the policy includes nobody, or only accounts of agents or custom, deleted or excluded roles, users or groups' } elseif (@(Get-Limit $_).Count -gt 0) { "Not every sign-in: only under a condition ($(@(Get-Limit $_) -join ', '))" } else { 'None of the three apps' }) }
        })
        $expected = 'Policies that are on require token protection for Exchange Online, SharePoint Online and Teams, on Windows devices that are registered or joined to Entra ID. A pilot group is enough to start.'
        if ($enabled.Count -gt 0) {
            $coveredApps = @($apps | Where-Object { $app = $_; @($covered.Values | Where-Object { $_.Id -contains $app.Id }).Count -gt 0 })
            $counting = @($enabled | Where-Object { $covered[[string]$_.id].Count -gt 0 })
            $missing = @($apps | Where-Object { $_.Id -notin @($coveredApps | ForEach-Object { $_.Id }) } | ForEach-Object { $_.Name })
            if ($missing.Count -gt 0) {
                $nobody = @($enabled | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -eq 'Yes' }).Count
                $nobodyText = if ($nobody -gt 0) { " $(Format-CAInvCount $nobody 'policy' 'policies') $(if ($nobody -eq 1) { 'applies' } else { 'apply' }) to nobody." } else { '' }
                $limitedCount = @($enabled | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -ne 'Yes' -and @(Get-Limit $_).Count -gt 0 }).Count
                $limitedText = if ($limitedCount -gt 0) { " $(Format-CAInvCount $limitedCount 'policy' 'policies') $(if ($limitedCount -eq 1) { 'protects' } else { 'protect' }) only the sign-ins that meet a condition, such as a location or a risk level." } else { '' }
                return Complete-CAInvTest -Passed $false -Summary "Token protection is on, but not for $(Join-Name $missing), so a stolen sign-in token for those apps can be replayed from another device.$nobodyText$limitedText" -Table $rows -Expected $expected -AffectedObjects $enabled -AffectedObjectType ConditionalAccess -Evidence $enabled
            }
            # Passed may not rest on a policy of which it is not known whether it targets anybody.
            $sure = @($counting | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -ne 'Unknown' })
            $unsure = @($apps | Where-Object { $app = $_; @($sure | Where-Object { $covered[[string]$_.id].Id -contains $app.Id }).Count -eq 0 })
            if ($unsure.Count -gt 0) { throw 'It is not known whether a policy with token protection applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.' }
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $sure.Count 'policy' 'policies') $(if ($sure.Count -eq 1) { 'uses' } else { 'use' }) token protection for Exchange Online, SharePoint Online and Teams, so a sign-in token stolen from a user of $(if ($sure.Count -eq 1) { 'this policy' } else { 'these policies' }) cannot be replayed from another device. Which users that are is not judged." -Table $rows -AffectedObjects $sure -AffectedObjectType ConditionalAccess -Evidence $sure
        }
        $summary = 'No policy that is on uses token protection, so a stolen sign-in token can be replayed from another device.'
        if ($withTokenProtection.Count -gt 0) { $summary += " $(Format-CAInvCount $withTokenProtection.Count 'policy' 'policies') $(if ($withTokenProtection.Count -eq 1) { 'has' } else { 'have' }) it but $(if ($withTokenProtection.Count -eq 1) { 'is' } else { 'are' }) not on." }
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects $withTokenProtection -AffectedObjectType ConditionalAccess -Evidence $withTokenProtection
    }
    catch { Complete-CAInvTest -Investigate -Summary "Token protection could not be assessed: $($_.Exception.Message)" }
}
