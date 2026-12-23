function Test-MpCAInvEvidence09 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-09',Title='Risk-based CA policy present',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1078.004',Control=('cis-m365:5.2.2.6','cis-m365:5.2.2.7'),Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # Risk conditions need Entra ID P2. Foundation-01 fails a risk policy in a tenant without it.
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 was not detected, so risk-based Conditional Access is not available.' -Evidence $licenses -Fix (Get-CAInvLicenseFix -License 'Entra ID P2') }
        # The Prefer header makes Graph return riskRemediation; without it that control reads as unknownFutureValue.
        $policies = @(Read-CAInvGraph -Uri 'identity/conditionalAccess/policies' -ApiVersion v1.0 -Headers @{ Prefer = 'include-unknown-enum-members' })
        $enabled = @($policies | Where-Object { Test-CAInvPolicyEnabled -Policy $_ })
        $userRiskPolicies = @($enabled | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.userRiskLevels' -Default @()).Count -gt 0 })
        $signInRiskPolicies = @($enabled | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.signInRiskLevels' -Default @()).Count -gt 0 })
        $combined = @($userRiskPolicies | Where-Object { $_.id -in @($signInRiskPolicies.id) -and (Test-CAInvPolicyModernClients -Policy $_) })

        # Microsoft recommends one policy per condition: remediation at high user risk, MFA at medium and high sign-in risk.
        function Test-Remediation($Policy) {
            $controls = @(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @() | Where-Object { $_ })
            $operator = [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default 'AND')
            # With OR, another control, a strength, terms of use or a custom factor satisfies the policy without remediation.
            $others = @('grantControls.termsOfUse', 'grantControls.customAuthenticationFactors', 'grantControls.authenticationStrength.id' |
                    ForEach-Object { Get-CAInvProperty -InputObject $Policy -Path $_ -Default @() } | Where-Object { $_ }).Count
            (@($controls | Where-Object { $_ -in @('riskRemediation', 'passwordChange') }).Count -gt 0) -and ($operator -ne 'OR' -or $controls.Count + $others -le 1)
        }
        function New-Part($Label, $Risk, $Level, $Candidates, $Allow, $Need) {
            # A policy that anything but its own risk narrows leaves risky sign-ins open, so it does not count.
            $narrowed = @($Candidates | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow $Allow, 'Platforms').Count -gt 0 })
            $counted = @($Candidates | Where-Object { $_ -notin $narrowed })
            # Policies per device platform count together when no platform is left out.
            $limited = @($counted | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow $Allow).Count -gt 0 })
            if ($limited.Count -gt 0 -and @(Get-CAInvPolicySlice -Policies $counted -Platform).Count -eq 0) {
                $narrowed += $limited
                $counted = @($counted | Where-Object { $_ -notin $limited })
                $limited = @()
            }
            [pscustomobject]@{
                Label = $Label; Risk = $Risk; Level = $Level; Allow = $Allow; Need = $Need
                Counted = $counted; Narrowed = $narrowed; Limited = $limited
                Slices = @(); Missing = @(); Coverage = $null
            }
        }
        $userPart = New-Part 'user risk' 'User risk' 'high user risk' @($userRiskPolicies | Where-Object {
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.userRiskLevels' -Default @()) -contains 'high' -and (Test-Remediation $_)
            }) 'UserRisk' 'requires risk remediation or a password change at high user risk'
        # With OR, a custom factor is a way in without MFA.
        $stopping = @($signInRiskPolicies | Where-Object {
                (Test-CAInvPolicyBlocks -Policy $_) -or ((Test-CAInvPolicyRequiresMfa -Policy $_) -and
                    ([string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.operator' -Default 'AND') -ne 'OR' -or
                    @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.customAuthenticationFactors' -Default @() | Where-Object { $_ }).Count -eq 0))
            })
        $signInParts = @(foreach ($level in 'high', 'medium') {
                New-Part "$level sign-in risk" "Sign-in risk, $level" "$level sign-in risk" @($stopping | Where-Object {
                        @(Get-CAInvProperty -InputObject $_ -Path 'conditions.signInRiskLevels' -Default @()) -contains $level
                    }) 'SignInRisk' "requires MFA, an authentication strength or a block at $level sign-in risk"
            })
        $highSignIn = @($signInParts[0].Counted)
        $signInCounted = @($signInParts | ForEach-Object { $_.Counted } | Sort-Object id -Unique)
        # One part when the same policies cover both levels.
        if ((@($signInParts[0].Counted.id | Sort-Object) -join ',') -eq (@($signInParts[1].Counted.id | Sort-Object) -join ',')) {
            $same = $signInParts[0]
            $same.Label = 'medium and high sign-in risk'
            $same.Risk = 'Sign-in risk, medium and high'
            $same.Level = 'medium and high sign-in risk'
            $same.Need = 'requires MFA, an authentication strength or a block at medium and high sign-in risk'
            $same.Narrowed = @(@($same.Narrowed) + @($signInParts[1].Narrowed) | Sort-Object id -Unique)
            $signInParts = @($same)
        }
        $parts = @($userPart) + $signInParts

        $problems = @()
        foreach ($part in $parts) {
            if ($part.Counted.Count -eq 0) { $problems += [pscustomobject]@{ Part = $part.Risk; Gap = "No policy that is on $($part.Need)" }; continue }
            # A resource that a policy excludes has to be covered by another policy of the same part.
            # The apps that Learn recommends to exclude may be left out. A policy with risk remediation or a password
            # change is meant for all resources, so there they may not.
            $missing = @()
            $ignore = @(if ($part -ne $userPart) { Get-CAInvLearnAppExclusion })
            $part.Slices = @(Get-CAInvPolicySlice -Policies $part.Counted -Platform:($part.Limited.Count -gt 0) -Application -IgnoreApplication $ignore -Missing ([ref]$missing))
            $part.Missing = @($missing)
            if ($part.Missing.Count -gt 0) { $problems += [pscustomobject]@{ Part = $part.Risk; Gap = "The policies for $($part.Label) together leave resources out: $($part.Missing -join ', ')" } }
        }
        if ($combined.Count -gt 0) { $problems += [pscustomobject]@{ Part = 'Both risks'; Gap = "$(Format-CAInvCount $combined.Count 'policy' 'policies') combine$(if ($combined.Count -eq 1) { 's' }) user risk and sign-in risk, which Microsoft advises against" } }

        # Every part must include every enabled user. Each is measured on its own, so a user left out of one part is a
        # gap even when another part covers the user.
        # Learn (Authentication and Conditional Access for External ID): user risk cannot be resolved for external
        # users, and Microsoft advises excluding them from the user risk and sign-in risk policies. They are left out.
        $users = @()
        $overriding = @()
        $overlapUnread = 0
        # A block for all resources, without an exclusion, that nothing but high user risk narrows. The remediation of a user it reaches never starts.
        $blocking = @($userRiskPolicies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.userRiskLevels' -Default @()) -contains 'high' -and (Test-CAInvPolicyBlocks -Policy $_) })
        $fullBlocks = @($blocking | Where-Object {
                @(Get-CAInvPolicyNarrowing -Policy $_ -Allow 'UserRisk').Count -eq 0 -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ }).Count -eq 0 -and
                -not (Test-CAInvPolicyFiltersAppsOut $_)
            })
        # The same block with apps left out.
        $partBlocks = @($blocking | Where-Object {
                $_ -notin $fullBlocks -and @(Get-CAInvPolicyNarrowing -Policy $_ -Allow 'UserRisk').Count -eq 0 -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All'
            })
        $unread = ''
        $unreadError = $null
        try {
            $users = @(Get-CAInvCoverageUser | Where-Object { (Get-CAInvUserGuestType -User $_) -notin @('b2bCollaborationGuest', 'b2bCollaborationMember') })
            foreach ($part in @($parts | Where-Object { $_.Counted.Count -gt 0 -and $_.Missing.Count -eq 0 })) {
                $everywhere = @($part.Counted | Where-Object {
                        $_ -notin $part.Limited -and
                        @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                        @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ }).Count -eq 0 -and
                        -not (Test-CAInvPolicyFiltersAppsOut $_)
                    })
                try {
                    $part.Coverage = Get-CAInvUserCoverage -Policies $everywhere -Users $users -Slices $part.Slices -Narrowed $part.Narrowed -Allow $part.Allow
                }
                catch {
                    # The other parts are still measured: they can prove a gap.
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unreadError = $_
                    continue
                }
                if ($part.Coverage.Verdict -eq 'Failed') { $problems += [pscustomobject]@{ Part = $part.Risk; Gap = "The $($part.Label) policies leave users uncovered: $($part.Coverage.Count)" } }
            }
            # Learn (risk-based access policies): a block overrides remediation, so assign a user to only one of them. A block
            # that leaves apps out still overrides it on every other resource. Only remediation for all resources is sure to
            # meet such a block on a resource.
            $broad = @($userPart.Counted | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' })
            foreach ($pair in @(@{ Blocks = $fullBlocks; Remediation = $userPart.Counted; Part = $false }, @{ Blocks = $partBlocks; Remediation = $broad; Part = $true })) {
                if ($pair.Blocks.Count -eq 0 -or $pair.Remediation.Count -eq 0) { continue }
                try {
                    $found = Get-CAInvUserOverlap -First $pair.Blocks -Second $pair.Remediation -Users $users
                    $overriding += @($found.FirstPolicies)
                    $overlapUnread = [Math]::Max($overlapUnread, $found.Unread)
                    $count = $found.Users.Count
                    if ($count -gt 0) {
                        $names = @($found.FirstPolicies | ForEach-Object { "'$($_.displayName)'" }) -join ', '
                        $partText = if ($pair.Part) { ' (with apps left out)' } else { '' }
                        $problems += [pscustomobject]@{ Part = 'User risk'; Gap = "$(Format-CAInvCount $count 'user') $(if ($count -eq 1) { 'is' } else { 'are' }) blocked at high user risk by $names$partText and also $(if ($count -eq 1) { 'has' } else { 'have' }) to remediate, and a block overrides the remediation" }
                    }
                }
                catch {
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unreadError = $_
                }
            }
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $unreadError = $_
        }
        # A gap that is already proven stays Failed.
        if ($unreadError) {
            if ($problems.Count -eq 0) { throw $unreadError }
            $unread = " The coverage per user could not be measured: $($unreadError.Exception.Message)"
        }

        $partly = @($parts | Where-Object { $_.Coverage -and $_.Coverage.Verdict -eq 'Skipped' } | ForEach-Object Label)
        if ($problems.Count -gt 0 -and $partly.Count -gt 0) { $unread += " The coverage of the policies for $($partly -join ' and ') could not be fully measured." }

        $narrowedNames = @{}
        foreach ($part in $parts) {
            foreach ($policy in $part.Narrowed) {
                $narrowedNames[[string]$policy.id] = @(Get-CAInvPolicyNarrowing -Policy $policy -Allow $part.Allow | ForEach-Object Label) -join ', '
            }
        }
        $leftOut = @($signInCounted | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() } | Where-Object { $_ -in @(Get-CAInvLearnAppExclusion) } | Sort-Object -Unique)
        # Recommendations, not part of the verdict.
        $notEveryTime = @($signInCounted | Where-Object { -not (Test-CAInvPolicyBlocks -Policy $_) -and (Get-CAInvSignInFrequencyHour -Policy $_) -ne 0 })
        $notResistant = @($highSignIn | Where-Object {
                if (Test-CAInvPolicyBlocks -Policy $_) { return $false }
                $strengthIds = @('00000000-0000-0000-0000-000000000004')
                $combinations = @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.allowedCombinations' -Default @() | Where-Object { $_ })
                if ($combinations.Count -gt 0 -and @($combinations | Where-Object { $_ -notin 'windowsHelloForBusiness', 'fido2', 'x509CertificateMultiFactor' }).Count -eq 0) {
                    $strengthIds += [string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '')
                }
                -not (Test-CAInvPolicyRequiresMfa -Policy $_ -PhishingResistant -StrengthIds $strengthIds)
            })
        $facts = [ordered]@{
            'Left out by design' = if ($leftOut.Count -gt 0) { "A sign-in risk policy leaves out $($leftOut -join ', '), which Microsoft Learn recommends to exclude." }
            'Sign-in frequency' = if ($notEveryTime.Count -gt 0) { "$(Format-CAInvCount $notEveryTime.Count 'counted sign-in risk policy' 'counted sign-in risk policies') $(if ($notEveryTime.Count -eq 1) { 'does' } else { 'do' }) not require a sign-in frequency of every time, which Microsoft Learn recommends." }
            'Strength' = if ($notResistant.Count -gt 0) { "$(Format-CAInvCount $notResistant.Count 'counted policy' 'counted policies') at high sign-in risk $(if ($notResistant.Count -eq 1) { 'does' } else { 'do' }) not require a phishing-resistant strength: ZT 41083 asks for it, Microsoft Learn also accepts the Multifactor authentication strength." }
            'Session controls' = ([string](Get-CAInvSessionControlFact)).Trim()
        }

        function Get-RiskRow($Policy) {
            $row = Get-CAInvPolicyRow -Policy $Policy
            $levels = @()
            $user = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.userRiskLevels' -Default @())
            $signIn = @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.signInRiskLevels' -Default @())
            if ($user.Count -gt 0) { $levels += "User risk: $($user -join ', ')" }
            if ($signIn.Count -gt 0) { $levels += "Sign-in risk: $($signIn -join ', ')" }
            $requires = @(@(Get-CAInvProperty -InputObject $Policy -Path 'grantControls.builtInControls' -Default @()) | Where-Object { $_ } | ForEach-Object {
                switch ($_) { 'mfa' { 'MFA' } 'block' { 'Block' } 'passwordChange' { 'Password change' } 'riskRemediation' { 'Risk remediation' } default { $_ } }
            })
            if (Get-CAInvProperty -InputObject $Policy -Path 'grantControls.authenticationStrength.id' -Default '') {
                $strength = [string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.authenticationStrength.displayName' -Default '')
                $requires += if ($strength) { "Strength: $strength" } else { 'Authentication strength' }
            }
            $hours = Get-CAInvSignInFrequencyHour -Policy $Policy
            $frequency = if ($null -eq $hours) { 'Not set' } elseif ($hours -eq 0) { 'Every time' } else { "$hours hours" }
            $meets = if ($Policy.id -in @($combined.id)) { 'No, it combines both risks' }
                elseif ($Policy.id -in @($overriding | ForEach-Object id)) { 'No, it blocks the remediation' }
                elseif ($Policy.id -in @($parts | ForEach-Object { $_.Counted.id })) { 'Yes' }
                elseif ($narrowedNames.ContainsKey([string]$Policy.id)) { "No, narrowed by $($narrowedNames[[string]$Policy.id])" }
                elseif ($row.State -eq 'Report-only') { 'No, report-only' }
                elseif ($row.State -eq 'Off') { 'No, off' }
                elseif ($signIn.Count -eq 0 -and $user -notcontains 'high') { 'No, not at high user risk' }
                elseif ($user.Count -eq 0 -and @($signIn | Where-Object { $_ -in 'high', 'medium' }).Count -eq 0) { 'No, low sign-in risk only' }
                elseif ($signIn.Count -eq 0 -and (Test-CAInvPolicyBlocks -Policy $Policy)) { 'No, it blocks instead of remediating' }
                elseif ([string](Get-CAInvProperty -InputObject $Policy -Path 'grantControls.operator' -Default 'AND') -eq 'OR' -and $requires.Count -gt 1) { 'No, another control also satisfies it (OR)' }
                elseif ($signIn.Count -eq 0) { 'No, no risk remediation' }
                else { 'No, it requires no MFA or block' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Applies to' = $levels -join '; '; Requires = $requires -join ', '; 'Sign-in frequency' = $frequency; 'Meets recommendation' = $meets }
        }
        $shown = @($userRiskPolicies + $signInRiskPolicies | Sort-Object id -Unique | Sort-Object displayName)
        # Risk policies that are not on are shown too: they may be the one to switch on.
        $waiting = @($policies | Where-Object {
                -not (Test-CAInvPolicyEnabled -Policy $_) -and (@(Get-CAInvProperty -InputObject $_ -Path 'conditions.userRiskLevels' -Default @()).Count -gt 0 -or
                    @(Get-CAInvProperty -InputObject $_ -Path 'conditions.signInRiskLevels' -Default @()).Count -gt 0)
            } | Sort-Object displayName)
        $rows = @(@($shown) + @($waiting) | Where-Object { $_ } | ForEach-Object { Get-RiskRow $_ })
        # A null coverage result has no rows, so each part's rows are read only when that coverage exists.
        $measured = @($parts | Where-Object { $_.Coverage })
        $partial = @($measured | Where-Object { @($_.Coverage.ShortRows | Where-Object { $_.PSObject.Properties['Partly covered by'] }).Count -gt 0 }).Count -gt 0
        $userRows = @(foreach ($part in $measured) {
                foreach ($item in @($part.Coverage.ShortRows | Where-Object { $_ })) {
                    $line = [ordered]@{ Risk = $part.Risk; User = $item.User; Result = $item.Result; Why = $item.Why }
                    if ($partial) { $line['Partly covered by'] = [string](Get-CAInvProperty $item 'Partly covered by' '') }
                    [pscustomobject]$line
                }
            })
        $raw = [pscustomobject]@{
            policies = @(Get-CAInvPolicyEvidence @(@($shown) + @($waiting) | Where-Object { $_ }))
            users = @($measured | ForEach-Object { $_.Coverage.Evidence })
        }
        $notMeasured = @($measured | Where-Object { $_.Coverage.Verdict -eq 'Skipped' } | ForEach-Object { $_.Coverage.Summary } | Select-Object -Unique) -join ' '
        $customRole = @($measured | ForEach-Object { $_.Coverage.CustomRolePolicies } | Where-Object { $_ } | Select-Object -Unique)
        if ($customRole.Count -gt 0) { $facts['Custom role'] = "$($customRole -join ', ') uses a custom role that an uncovered user holds. Conditional Access ignores custom roles." }
        $link = [ordered]@{ 'Configure risk policies' = 'https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies' }
        $readPermission = 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory'
        $blocking = @($blocking | Where-Object { $_.id -notin @($overriding | ForEach-Object id) })

        if ($problems.Count -gt 0) {
            if ($blocking.Count -gt 0) { $facts['Block at high user risk'] = "$(Format-CAInvCount $blocking.Count 'policy' 'policies') $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }) at high user risk: that stops the user, but Microsoft recommends risk remediation." }
            $facts['Not measured'] = "$unread $notMeasured".Trim()

            # Only the steps for the causes that were found.
            $absent = @($parts | Where-Object { $_.Counted.Count -eq 0 })
            # A policy that is on at the right level with the wrong grant is corrected, not replaced, when it holds everyone and
            # every resource: otherwise a new grant is not enough. A combined policy is split.
            $combinedIds = @($combined | ForEach-Object id)
            $wrongUser = @()
            $wrongSignIn = @()
            # Learn recommends to leave these out of sign-in risk policies only.
            function Test-ForEveryone($Policy, $ByDesign) {
                @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.users.includeUsers' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $Policy -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ -and $_ -notin $ByDesign }).Count -eq 0 -and
                -not (Test-CAInvPolicyFiltersAppsOut $Policy)
            }
            $correctable = @(foreach ($part in $absent) {
                    $isUser = $part -eq $userPart
                    $path = if ($isUser) { 'conditions.userRiskLevels' } else { 'conditions.signInRiskLevels' }
                    $levels = @(if ($isUser) { 'high' } else { 'high', 'medium' | Where-Object { $part.Label -like "*$_*" } })
                    $pool = @(if ($isUser) { $userRiskPolicies | Where-Object { -not (Test-CAInvPolicyBlocks -Policy $_) -and -not (Test-Remediation $_) } }
                        else { $signInRiskPolicies | Where-Object { $_.id -notin @($stopping | ForEach-Object id) } })
                    $wrong = @($pool | Where-Object {
                            $has = @(Get-CAInvProperty -InputObject $_ -Path $path -Default @())
                            $_.id -notin $combinedIds -and @($levels | Where-Object { $_ -notin $has }).Count -eq 0 -and
                            @(Get-CAInvPolicyNarrowing -Policy $_ -Allow $part.Allow).Count -eq 0 -and
                            (Test-ForEveryone $_ @(if (-not $isUser) { Get-CAInvLearnAppExclusion }))
                        })
                    if ($wrong.Count -eq 0) { continue }
                    if ($isUser) { $wrongUser += $wrong } else { $wrongSignIn += $wrong }
                    $part
                })
            $absent = @($absent | Where-Object { $_ -notin $correctable })
            $create = @($absent | Where-Object { @($_.Narrowed | Where-Object { $_.id -notin $combinedIds }).Count -eq 0 })
            $settings = [ordered]@{}
            if ($absent -contains $userPart) { $settings['User risk policy'] = 'Condition **User risk: High**; grant **Require risk remediation**' }
            if (@($absent | Where-Object { $_ -ne $userPart }).Count -gt 0) { $settings['Sign-in risk policy'] = 'Condition **Sign-in risk: High and Medium**; grant **Require multifactor authentication**; session **Sign-in frequency: Every time**' }
            if ($settings.Count -gt 0) { $settings['Both'] = 'Include **All users**; exclude emergency accounts and **Guest or external users**; **All resources**; no other condition' }
            $narrowed = @($absent | ForEach-Object { $_.Narrowed } | Where-Object { $_.id -notin $combinedIds } | ForEach-Object displayName | Select-Object -Unique)
            # Without a policy for all resources the target is widened; otherwise the exclusion is what leaves them out. What is
            # open for another reason, such as a platform with a policy for one app, needs a policy of its own.
            $resources = @()
            $someApps = @()
            $second = $false
            foreach ($part in @($parts | Where-Object { $_.Missing.Count -gt 0 })) {
                $wide = @($part.Counted | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' })
                if ($wide.Count -eq 0) {
                    # One policy for every platform is enough; policies per platform only do it together.
                    $free = @($part.Counted | Where-Object { $_ -notin $part.Limited })
                    $names = @($(if ($free.Count -gt 0) { $free } else { $part.Counted }) | ForEach-Object displayName | Select-Object -Unique)
                    $someApps += "Set **Target resources** of $(if ($names.Count -gt 1) { if ($free.Count -eq 0) { 'each of ' } else { 'one of ' } })$(Format-CAInvFixName $names) to **All resources**."
                    continue
                }
                $slices = @(ConvertFrom-CAInvOpenSlice -Label $part.Missing -Policies $part.Counted)
                $excluding = @(Get-CAInvOpenAppPolicy -Slice $slices -Policies $wide)
                $resources += @($excluding | ForEach-Object displayName)
                if ($excluding.Count -eq 0 -or @($slices | Where-Object { -not $_.IsApp }).Count -gt 0) { $second = $true }
            }
            $resources = @($resources | Select-Object -Unique)
            $someApps = @($someApps | Select-Object -Unique)
            $blockers = @(if ($userPart.Counted.Count -eq 0) { @($fullBlocks) + @($partBlocks) | ForEach-Object displayName })
            $uncovered = @($measured | Where-Object { $_.Coverage.Verdict -eq 'Failed' } | ForEach-Object { $_.Counted } | ForEach-Object displayName | Select-Object -Unique)
            $hasMfa = @($wrongSignIn | Where-Object {
                    @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.builtInControls' -Default @()) -contains 'mfa' -or (Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '')
                })
            $orMfa = @($hasMfa | ForEach-Object displayName | Select-Object -Unique)
            $noMfa = @($wrongSignIn | Where-Object { $_ -notin $hasMfa } | ForEach-Object displayName | Select-Object -Unique)
            $steps = @(
                if ($create.Count -gt 0) { 'Go to **Entra ID** > **Conditional Access** > **Policies** > **New policy** and create the missing policy with the values below. Check **Policy impact** in **Report-only**, then set it to **On**.' }
                if ($narrowed.Count -gt 0) { "Leave $(Format-CAInvFixName $narrowed) as it is. Create a second policy next to it with the values below, without the condition that the policy table names. Check **Policy impact** in **Report-only**, then set it to **On**." }
                elseif ($create.Count -gt 0 -and $waiting.Count -gt 0) { "Check whether $(Format-CAInvFixName @($waiting | ForEach-Object displayName)) already has these values; then switch it on instead." }
                if ($wrongUser.Count -gt 0) { "In $(Format-CAInvFixName @($wrongUser | ForEach-Object displayName)), under **Grant**, select **Require risk remediation**, keep the authentication strength that comes with it, and remove the other controls. Choose **Require all the selected controls**." }
                if ($orMfa.Count -gt 0) { "In $(Format-CAInvFixName $orMfa), under **Grant**, keep only the MFA control or the authentication strength and remove the other controls." }
                if ($noMfa.Count -gt 0) { "In $(Format-CAInvFixName $noMfa), under **Grant**, add **Require multifactor authentication** and choose **Require all the selected controls**." }
                if (@(@($wrongUser) + @($wrongSignIn) | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeUsers' -Default @()).Count + @(Get-CAInvProperty -InputObject $_ -Path 'conditions.users.excludeGroups' -Default @()).Count -gt 0 }).Count -gt 0) { 'Check whom these policies exclude: only emergency accounts and guests should be left out.' }
                if ($blockers.Count -gt 0) { "Once a remediation policy is **On**, take its users out of $(Format-CAInvFixName $blockers): a block wins over remediation." }
                $someApps
                if ($resources.Count -gt 0) { "Remove the excluded application from $(Format-CAInvFixName $resources), or add a policy that asks the same for it." }
                if ($second) { 'Create a second policy with the same grant for what the gap table names. Test it in **Report-only**, then set it to **On**.' }
                if ($uncovered.Count -gt 0) { "In $(Format-CAInvFixName $uncovered), include the users marked **Not covered** or remove their exclusion. Use users or groups, not custom roles." }
                if ($combined.Count -gt 0) { "Turn $(Format-CAInvFixName @($combined | ForEach-Object displayName)), which combines both risks, off only after $(if ($create -contains $userPart -and $create.Count -gt 1) { 'both new policies' } else { 'separate user risk and sign-in risk policies' }) are **On**." }
                if ($overriding.Count -gt 0) { "Take the users who must remediate out of $(Format-CAInvFixName @($overriding | ForEach-Object displayName)), or out of the remediation policy: the block wins." }
                if ($settings.Count -eq 0 -and ($problems.Count -gt 1 -or -not $second -or $resources.Count + $someApps.Count -gt 0)) { 'Check the changes with **Policy impact**.' }
            )
            $watch = @(
                'Users without a registered MFA method are blocked by these policies.'
                $measured | ForEach-Object { Get-CAInvCoverageWatchOut -Coverage $_.Coverage } | Select-Object -Unique -First 2
            )
            $fix = Format-CAInvFix -Goal 'stop and remediate every risky user and sign-in with separate policies.' -Steps $steps -Settings $settings -WatchOut $watch -Link $link
            return Complete-CAInvTest -Passed $false -Summary "Not every risky user and sign-in is stopped and remediated automatically: $(Format-CAInvCount $problems.Count 'gap') in the risk policies." -PolicyTable $rows -Table $problems -UserTable $userRows -Fact $facts -MaxRows 60 -Expected 'Separate policies that are on require remediation at high user risk and MFA or a block at medium and high sign-in risk. Together they cover all resources and every enabled internal user.' -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $raw -Fix $fix
        }
        if ($users.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No users in scope' -Summary 'No enabled internal user was read (external users are left out), so the coverage of the risk policies is not measured.' -PolicyTable $rows -Evidence $raw -Fix 'Nothing to fix: there is no user to judge.'
        }
        $skippedCoverage = @($parts | ForEach-Object { $_.Coverage } | Where-Object { $_ -and $_.Verdict -eq 'Skipped' })
        if ($skippedCoverage.Count -gt 0) {
            $facts['Not measured'] = $notMeasured
            return Complete-CAInvTest -Skipped -Summary 'The recommended risk policies exist, but their coverage could not be fully measured.' -PolicyTable $rows -UserTable $userRows -Fact $facts -MaxRows 60 -Evidence $raw -Fix (Get-CAInvCoverageSkipFix -Coverage ([pscustomobject]@{ Total = ($skippedCoverage | Measure-Object -Property Total -Sum).Sum; Uncovered = @($skippedCoverage | ForEach-Object { $_.Uncovered }); Unknown = @($skippedCoverage | ForEach-Object { $_.Unknown }) }) -Permission $readPermission)
        }
        if ($overlapUnread -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "The recommended risk policies exist, but for $(Format-CAInvCount $overlapUnread 'user') it is not known whether they are blocked at high user risk instead of remediated." -PolicyTable $rows -Fact ([ordered]@{ 'Why' = 'A group or role of the policies could not be read.' }) -MaxRows 60 -Evidence $raw -Fix (Get-CAInvReadFix -Permission 'Group.Read.All', 'RoleManagement.Read.Directory')
        }
        $facts['Coverage'] = (@($parts | ForEach-Object { $_.Coverage.Note } | Select-Object -Unique) -join '').Trim()
        Complete-CAInvTest -Passed $true -Summary "Risk policies are in place: $(Format-CAInvCount $userPart.Counted.Count 'user risk policy' 'user risk policies') and $(Format-CAInvCount $signInCounted.Count 'sign-in risk policy' 'sign-in risk policies') cover every enabled internal user on all resources." -PolicyTable $rows -UserTable $userRows -Fact $facts -MaxRows 60 -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $raw -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risk-based CA policies could not be read: $($_.Exception.Message)" -Expected 'The licenses, Conditional Access policies and users can be read.' -Fix (Get-CAInvReadFix -Permission 'Organization.Read.All', 'Policy.Read.All', 'User.Read.All', 'Group.Read.All', 'RoleManagement.Read.Directory') }
}
