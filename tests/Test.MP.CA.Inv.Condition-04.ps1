function Test-MpCAInvCondition04 {
    [MaesterTest(Id='MP.CA.Inv.Condition-04',Title='Token Protection enforced',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1550.004',Control=('cis-m365:5.2.2.16','nist-800-53-r5:SC-23'),Service='Graph',Tag=('Condition','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $permission = 'Policy.Read.All', 'RoleManagement.Read.Directory'
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $carries = @($policies | Where-Object { $null -ne (Get-CAInvProperty $_ 'sessionControls.secureSignInSession') })
        if ($carries.Count -eq 0) {
            $beta = @(Read-CAInvGraph 'identity/conditionalAccess/policies' -ApiVersion beta)
            if ($policies.Count -gt 0 -and $beta.Count -eq 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'Policies not returned' -Summary 'Token protection could not be read: Graph returned no policies in beta, the version that shows it.' -Evidence @(Get-CAInvPolicyEvidence $policies) -Fix (Get-CAInvReadFix -Permission 'Policy.Read.All')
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
        # Learn: for these apps it works in desktop and mobile apps on Windows, macOS and iOS. The browser is in preview, for Azure Resource Manager only.
        function Get-Unsupported($Policy) {
            $types = @(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @() | Where-Object { $_ })
            $on = @(Get-CAInvProperty $Policy 'conditions.platforms.includePlatforms' @() | Where-Object { $_ })
            $off = @(Get-CAInvProperty $Policy 'conditions.platforms.excludePlatforms' @() | Where-Object { $_ })
            if ($types.Count -gt 0 -and $types -notcontains 'all' -and $types -notcontains 'mobileAppsAndDesktopClients') { 'these client apps' }
            if (@('windows', 'macOS', 'iOS' | Where-Object { ($on.Count -eq 0 -or $on -contains 'all' -or $on -contains $_) -and $off -notcontains $_ }).Count -eq 0) { 'these platforms' }
        }
        function Get-CoveredApp($Policy) {
            # Which users a policy targets is not judged (Microsoft advises a pilot group), only that it targets somebody.
            if ((Get-CAInvPolicyReachesNobody -Policy $Policy -People) -eq 'Yes') { return @() }
            # Learn's own recipe limits the policy to Windows and to desktop apps, and excludes devices with a filter. Any other condition leaves sign-ins without it.
            if (@(Get-Limit $Policy).Count -gt 0 -or @(Get-Unsupported $Policy).Count -gt 0) { return @() }
            @($apps | Where-Object { (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application $_.Id) -or (Test-CAInvPolicyMayIncludeApplication -Policy $Policy -Application $_.Id) })
        }
        # The apps that the policy itself shows, without those that only its application filter decides.
        function Get-ShownApp($Policy) { @(Get-CoveredApp $Policy | Where-Object { -not (Test-CAInvPolicyMayIncludeApplication -Policy $Policy -Application $_.Id) }) }
        function Get-AppText($Policy) {
            $shown = @(Get-ShownApp $Policy | ForEach-Object Name)
            $filter = @(Get-CoveredApp $Policy | ForEach-Object Name | Where-Object { $_ -notin $shown })
            $shown
            if ($filter.Count -gt 0) { "$($filter -join ', ') (only if its application filter keeps $(if ($filter.Count -eq 1) { 'it' } else { 'them' }) in)" }
        }
        function Join-Name($Names) { if ($Names.Count -le 1) { $Names -join '' } else { "$(@($Names | Select-Object -SkipLast 1) -join ', ') and $($Names[-1])" } }
        $covered = @{}
        foreach ($policy in $enabled) { $covered[[string]$policy.id] = @(Get-CoveredApp $policy) }
        $rows = @($withTokenProtection | Sort-Object @{ Expression = { $_.state -ne 'enabled' } }, displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $names = @(Get-AppText $_)
            $reach = Get-CAInvPolicyReachesNobody -Policy $_ -People
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Token protection for' = $(if ($names.Count -gt 0) { "$($names -join ', ')$(if ($reach -eq 'Unknown') { ' (not known whether the policy applies to anybody)' })" } elseif ($reach -eq 'Yes') { 'Nobody: includes no person' } elseif (@(Get-Unsupported $_).Count -gt 0) { "None: token protection does not work for $(@(Get-Unsupported $_) -join ' and ')" } elseif (@(Get-Limit $_).Count -gt 0) { "Not every sign-in: only under a condition ($(@(Get-Limit $_) -join ', '))" } else { 'None of the three apps' }) }
        })
        $facts = [ordered]@{}
        if ($withTokenProtection.Count -eq 0) { $facts['Policies'] = 'None has token protection.' }
        if (@($rows | Where-Object { $_.'Token protection for' -like 'Nobody:*' }).Count -gt 0) { $facts['Nobody'] = 'The policy includes nobody, or only accounts of agents or custom, deleted or excluded roles, users or groups.' }
        if (@($rows | Where-Object { $_.'Token protection for' -like '*(not known*' }).Count -gt 0) { $facts['Not known'] = 'For a policy marked so, its user conditions, a role definition or the accounts of agents could not be judged.' }
        $evidence = @(Get-CAInvPolicyEvidence $(if ($withTokenProtection.Count -gt 0) { $withTokenProtection } else { $policies }))
        $expected = 'Policies that are on require token protection for Exchange Online, SharePoint Online and Teams. A pilot group is enough to start.'
        $link = [ordered]@{ 'Deploy token protection on Windows' = 'https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows' }
        $watch = 'Apps that do not support token protection are blocked. Start with a pilot group.'
        $resources = '**Office 365 Exchange Online**, **Office 365 SharePoint Online** and **Microsoft Teams Services**'
        $settings = [ordered]@{
            'Users, include'               = 'A pilot group'
            'Target resources'             = $resources
            'Conditions, device platforms' = 'Windows'
            'Conditions, client apps'      = 'Mobile apps and desktop clients only'
            'Session'                      = 'Require token protection for sign-in sessions'
        }
        $browserNote = 'Leave **Browser** unchecked under client apps, or sign-ins in the browser can be blocked.'
        if ($enabled.Count -gt 0) {
            $coveredApps = @($apps | Where-Object { $app = $_; @($covered.Values | Where-Object { $_.Id -contains $app.Id }).Count -gt 0 })
            $counting = @($enabled | Where-Object { $covered[[string]$_.id].Count -gt 0 })
            $missing = @($apps | Where-Object { $_.Id -notin @($coveredApps | ForEach-Object { $_.Id }) } | ForEach-Object { $_.Name })
            if ($missing.Count -gt 0) {
                $nobody = @($enabled | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -eq 'Yes' })
                if ($nobody.Count -gt 0) { $facts['Applies to nobody'] = "$(Format-CAInvCount $nobody.Count 'policy' 'policies') $(if ($nobody.Count -eq 1) { 'applies' } else { 'apply' }) to nobody." }
                $limited = @($enabled | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -ne 'Yes' -and @(Get-Limit $_).Count -gt 0 })
                $unsupported = @($enabled | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -ne 'Yes' -and $_ -notin $limited -and @(Get-Unsupported $_).Count -gt 0 })
                if ($limited.Count -gt 0) { $facts['Only under a condition'] = "$(Format-CAInvCount $limited.Count 'policy' 'policies') $(if ($limited.Count -eq 1) { 'protects' } else { 'protect' }) only the sign-ins that meet a condition, such as a location or a risk level." }
                $limited = @($limited) + @($unsupported)
                $appNames = @{ 'Exchange Online' = 'Office 365 Exchange Online'; 'SharePoint Online' = 'Office 365 SharePoint Online'; 'Teams' = 'Microsoft Teams Services' }
                $add = @($missing | ForEach-Object { "**$($appNames[$_])**" }) -join ', '
                # An app that a policy excludes is not added by selecting it: it has to leave the exclusions.
                $excluding = @{}
                $viaGroup = @()
                foreach ($policy in @($enabled | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -ne 'Yes' -and @(Get-Limit $_).Count -eq 0 -and @(Get-Unsupported $_).Count -eq 0 })) {
                    $out = @(Get-CAInvProperty $policy 'conditions.applications.excludeApplications' @())
                    foreach ($app in @($apps | Where-Object { $_.Name -in $missing -and ($_.Id -in $out -or 'Office365' -in $out) })) { if ($app.Id -notin $out) { $viaGroup += $app.Name }; $excluding[$app.Name] = @(@($excluding[$app.Name]) + $policy.displayName | Where-Object { $_ }) }
                }
                $goal, $steps = if ($excluding.Count -gt 0) {
                    $gone = @($missing | Where-Object { $excluding.ContainsKey($_) })
                    $rest = @($missing | Where-Object { -not $excluding.ContainsKey($_) })
                    $from = @($gone | ForEach-Object { $excluding[$_] } | Select-Object -Unique)
                    "add $(Join-Name $missing) to token protection."
                    @("Go to **Entra ID** > **Conditional Access** > **Policies** and open $(Format-CAInvFixName $from)."
                        "Under **Target resources** > **Exclude**, remove $(@($gone | ForEach-Object { if ($_ -in $viaGroup) { '**Office 365**' } else { "**$($appNames[$_])**" } } | Select-Object -Unique) -join ', ') from the exclusions, and save."
                        if ($rest.Count -gt 0) { "Make sure that **Target resources** also includes $(@($rest | ForEach-Object { "**$($appNames[$_])**" }) -join ', '), and save." })
                }
                elseif ($counting.Count -gt 0) {
                    "add $(Join-Name $missing) to token protection."
                    @("Go to **Entra ID** > **Conditional Access** > **Policies** and open $(Format-CAInvFixName @($counting | ForEach-Object displayName))."
                        "Under **Target resources** > **Select resources**, add $add, and save.")
                }
                elseif ($limited.Count -gt 0) {
                    'create a second token protection policy that protects every sign-in.'
                    @("Leave $(Format-CAInvFixName @($limited | ForEach-Object displayName)) as $(if ($limited.Count -eq 1) { 'it is: it applies' } else { 'they are: they apply' }) only under a condition."
                        'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and set the values in the table, without that condition.'
                        'Leave the new policy in **Report-only** and use **Policy impact** to see whose sign-ins it would change.'
                        'Set the new policy to **On**.')
                }
                elseif ($nobody.Count -gt 0) {
                    "make $(Format-CAInvFixName @($nobody | ForEach-Object displayName)) apply to people."
                    @('Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                        'Under **Users**, include a pilot group, and check that the exclusions do not remove it again.'
                        "Check that **Target resources** holds $resources.")
                }
                else {
                    "add the three apps to $(Format-CAInvFixName @($enabled | ForEach-Object displayName))."
                    @('Go to **Entra ID** > **Conditional Access** > **Policies** and open the policy.'
                        "Under **Target resources** > **Select resources**, add $resources, and save.")
                }
                $new = $excluding.Count -eq 0 -and $counting.Count -eq 0 -and $limited.Count -gt 0
                $fix = Format-CAInvFix -Goal $goal -Steps $steps -Settings $(if ($new) { $settings }) -WatchOut @($watch; if ($new) { $browserNote }) -Link $link
                return Complete-CAInvTest -Passed $false -Summary "Token protection is on, but not for $(Join-Name $missing), so a stolen sign-in token for those apps can be replayed from another device." -Table $rows -Fact $facts -Expected $expected -AffectedObjects $enabled -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
            }
            # Passed may not rest on a policy of which it is not known whether it targets anybody.
            $sure = @($counting | Where-Object { (Get-CAInvPolicyReachesNobody -Policy $_ -People) -ne 'Unknown' })
            $unsure = @($apps | Where-Object { $app = $_; @($sure | Where-Object { $covered[[string]$_.id].Id -contains $app.Id }).Count -eq 0 })
            if ($unsure.Count -gt 0) { throw 'It is not known whether a policy with token protection applies to anybody: its user conditions, a role definition or the accounts of agents could not be judged.' }
            # Passed may not rest on a policy that only an application filter keeps on one of the apps.
            $filtered = @($apps | Where-Object { $app = $_; @($sure | Where-Object { @(Get-ShownApp $_ | ForEach-Object Id) -contains $app.Id }).Count -eq 0 })
            if ($filtered.Count -gt 0) {
                return Complete-CAInvAppFilterReview -Policy @($sure | Where-Object { $policy = $_; @($filtered | Where-Object { $covered[[string]$policy.id].Id -contains $_.Id }).Count -gt 0 }) -Lead 'Token protection is on for Exchange Online, SharePoint Online and Teams' -Resource (Join-Name @($filtered | ForEach-Object Name)) -Table $rows -Fact $facts -Expected $expected -Evidence $evidence -Link $link
            }
            $facts['Users'] = 'Which users the policies target is not judged.'
            return Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $sure.Count 'policy' 'policies') $(if ($sure.Count -eq 1) { 'uses' } else { 'use' }) token protection for Exchange Online, SharePoint Online and Teams, so a stolen sign-in token of these users cannot be replayed elsewhere." -Table $rows -Fact $facts -AffectedObjects $sure -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $summary = 'No policy that is on uses token protection, so a stolen sign-in token can be replayed from another device.'
        if ($withTokenProtection.Count -gt 0) { $summary += " $(Format-CAInvCount $withTokenProtection.Count 'policy' 'policies') $(if ($withTokenProtection.Count -eq 1) { 'has' } else { 'have' }) it but $(if ($withTokenProtection.Count -eq 1) { 'is' } else { 'are' }) not on." }
        # Policies that are not on and together would cover the three apps once they are on.
        $ready = @($withTokenProtection | Where-Object { @(Get-ShownApp $_).Count -gt 0 })
        $readyApps = @($ready | ForEach-Object { Get-ShownApp $_ } | ForEach-Object Id | Select-Object -Unique)
        $readyNames = @(if ($readyApps.Count -eq $apps.Count) { $ready | ForEach-Object displayName })
        $fix = Get-CAInvPolicyFix -Goal 'create a token protection policy for a pilot group.' -Ready $readyNames -Settings $settings -WatchOut @($watch, $browserNote) -Link $link
        Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Fact $facts -Expected $expected -AffectedObjects $withTokenProtection -AffectedObjectType ConditionalAccess -Evidence $evidence -Fix $fix
    }
    catch { Complete-CAInvTest -Investigate -Summary "Token protection could not be assessed: $($_.Exception.Message)" -Fix (Get-CAInvReadFix -Permission $permission) }
}
