function Test-MpCAInvEvidence09 {
    [MaesterTest(Id='MP.CA.Inv.Evidence-09',Title='Risk-based CA policy present',Product='entra',Feature='conditional-access',Area='access-control',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Medium',Mitre='T1078.004',Control=('cis-m365:5.2.2.6','cis-m365:5.2.2.7'),Service='Graph',Tag='Evidence',HelpUrl='https://learn.microsoft.com/en-us/entra/id-protection/concept-identity-protection-policies',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        # Risk conditions need Entra ID P2. Foundation-01 fails a risk policy in a tenant without it.
        $licenses = Get-CAInvLicense
        if (-not $licenses.EntraIdP2) { return Complete-CAInvTest -Skipped -Summary 'Entra ID P2 was not detected, so risk-based Conditional Access is not available.' }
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
            if ($part.Counted.Count -eq 0) { $problems += "no policy that is on $($part.Need)"; continue }
            # A resource that a policy excludes has to be covered by another policy of the same part.
            # The apps that Learn recommends to exclude may be left out. A policy with risk remediation or a password
            # change is meant for all resources, so there they may not.
            $missing = @()
            $ignore = @(if ($part -ne $userPart) { Get-CAInvLearnAppExclusion })
            $part.Slices = @(Get-CAInvPolicySlice -Policies $part.Counted -Platform:($part.Limited.Count -gt 0) -Application -IgnoreApplication $ignore -Missing ([ref]$missing))
            $part.Missing = @($missing)
            if ($part.Missing.Count -gt 0) { $problems += "the policies for $($part.Label) together leave resources out: $($part.Missing -join ', ')" }
        }
        if ($combined.Count -gt 0) { $problems += "$(Format-CAInvCount $combined.Count 'policy' 'policies') combine$(if ($combined.Count -eq 1) { 's' }) user risk and sign-in risk, which Microsoft advises against" }

        # Every part must include every enabled user. Each is measured on its own, so a user left out of one part is a
        # gap even when another part covers the user.
        # Learn (Authentication and Conditional Access for External ID): user risk cannot be resolved for external
        # users, and Microsoft advises excluding them from the user risk and sign-in risk policies. They are left out.
        $users = @()
        $overlap = $null
        $partText = ''
        # A block for all resources, without an exclusion, that nothing but high user risk narrows. The remediation of a user it reaches never starts.
        $blocking = @($userRiskPolicies | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.userRiskLevels' -Default @()) -contains 'high' -and (Test-CAInvPolicyBlocks -Policy $_) })
        $fullBlocks = @($blocking | Where-Object {
                @(Get-CAInvPolicyNarrowing -Policy $_ -Allow 'UserRisk').Count -eq 0 -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' -and
                @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() | Where-Object { $_ }).Count -eq 0 -and
                -not (Test-CAInvPolicyFiltersAppsOut $_)
            })
        # The same block with an app left out: Learn does not describe that case, so it is named and does not decide.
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
                    $named = Get-CAInvPolicyRole -Policies @(@($part.Counted) + @($part.Narrowed))
                    $part.Coverage = Get-CAInvUserCoverage -Policies $everywhere -Users $users -Slices $part.Slices -Narrowed $part.Narrowed -Allow $part.Allow -IgnoreRoleId $named.Custom -UnreadRoleId $named.Unread
                }
                catch {
                    # The other parts are still measured: they can prove a gap.
                    if (-not (Test-CAInvReadError $_)) { throw }
                    $unreadError = $_
                    continue
                }
                if ($part.Coverage.Verdict -eq 'Failed') { $problems += "$($part.Label) policies leave users uncovered: $($part.Coverage.Summary)" }
            }
            # Only remediation for all resources is sure to meet such a block on a resource.
            $broad = @($userPart.Counted | Where-Object { @(Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.includeApplications' -Default @()) -contains 'All' })
            if ($partBlocks.Count -gt 0 -and $broad.Count -gt 0) {
                try {
                    $named = Get-CAInvPolicyRole -Policies @($partBlocks + $broad)
                    $partOverlap = Get-CAInvUserOverlap -First $partBlocks -Second $broad -Users $users -IgnoreRoleId $named.Custom -UnreadRoleId $named.Unread
                    $count = $partOverlap.Users.Count
                    if ($count -gt 0) {
                        $names = @($partOverlap.FirstPolicies | ForEach-Object { "'$($_.displayName)'" }) -join ', '
                        $partText = " $(Format-CAInvCount $count 'user') who $(if ($count -eq 1) { 'has' } else { 'have' }) to remediate $(if ($count -eq 1) { 'is' } else { 'are' }) also blocked at high user risk by $names, which $(if ($partOverlap.FirstPolicies.Count -eq 1) { 'leaves' } else { 'leave' }) apps out. A block overrides remediation, and Microsoft advises to assign a user to only one of these policies. This does not decide the result."
                    }
                }
                catch {
                    # It never decides the result, so a failed read does not either.
                    if (-not (Test-CAInvReadError $_)) { throw }
                }
            }
            # Learn (risk-based access policies): a block overrides remediation, so assign a user to only one of them.
            if ($fullBlocks.Count -gt 0 -and $userPart.Counted.Count -gt 0) {
                try {
                    $named = Get-CAInvPolicyRole -Policies @($fullBlocks + $userPart.Counted)
                    $overlap = Get-CAInvUserOverlap -First $fullBlocks -Second $userPart.Counted -Users $users -IgnoreRoleId $named.Custom -UnreadRoleId $named.Unread
                    $count = $overlap.Users.Count
                    if ($count -gt 0) {
                        $names = @($overlap.FirstPolicies | ForEach-Object { "'$($_.displayName)'" }) -join ', '
                        $problems += "$(Format-CAInvCount $count 'user') $(if ($count -eq 1) { 'is' } else { 'are' }) blocked at high user risk by $names and also $(if ($count -eq 1) { 'has' } else { 'have' }) to remediate, and a block overrides the remediation"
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

        $narrowedNames = [ordered]@{}
        foreach ($part in $parts) {
            foreach ($policy in $part.Narrowed) {
                $narrowedNames[[string]$policy.id] = "'$($policy.displayName)' ($(@(Get-CAInvPolicyNarrowing -Policy $policy -Allow $part.Allow | ForEach-Object Label) -join ', '))"
            }
        }
        $notes = if ($narrowedNames.Count -gt 0) { " Not counted because it applies to only part of the sign-ins: $(@($narrowedNames.Values) -join ', ')." } else { '' }
        $leftOut = @($signInCounted | ForEach-Object { Get-CAInvProperty -InputObject $_ -Path 'conditions.applications.excludeApplications' -Default @() } | Where-Object { $_ -in @(Get-CAInvLearnAppExclusion) } | Sort-Object -Unique)
        if ($leftOut.Count -gt 0) { $notes += " A sign-in risk policy leaves out $($leftOut -join ', '), which Microsoft Learn recommends to exclude." }
        # Recommendations, not part of the verdict.
        $notes += $partText
        $notEveryTime = @($signInCounted | Where-Object { -not (Test-CAInvPolicyBlocks -Policy $_) -and (Get-CAInvSignInFrequencyHour -Policy $_) -ne 0 })
        if ($notEveryTime.Count -gt 0) { $notes += " $(Format-CAInvCount $notEveryTime.Count 'counted sign-in risk policy' 'counted sign-in risk policies') $(if ($notEveryTime.Count -eq 1) { 'does' } else { 'do' }) not require a sign-in frequency of every time, which Microsoft Learn recommends." }
        $notResistant = @($highSignIn | Where-Object {
                if (Test-CAInvPolicyBlocks -Policy $_) { return $false }
                $strengthIds = @('00000000-0000-0000-0000-000000000004')
                $combinations = @(Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.allowedCombinations' -Default @() | Where-Object { $_ })
                if ($combinations.Count -gt 0 -and @($combinations | Where-Object { $_ -notin 'windowsHelloForBusiness', 'fido2', 'x509CertificateMultiFactor' }).Count -eq 0) {
                    $strengthIds += [string](Get-CAInvProperty -InputObject $_ -Path 'grantControls.authenticationStrength.id' -Default '')
                }
                -not (Test-CAInvPolicyRequiresMfa -Policy $_ -PhishingResistant -StrengthIds $strengthIds)
            })
        if ($notResistant.Count -gt 0) { $notes += " $(Format-CAInvCount $notResistant.Count 'counted policy' 'counted policies') at high sign-in risk $(if ($notResistant.Count -eq 1) { 'does' } else { 'do' }) not require a phishing-resistant strength: ZT 41083 asks for it, Microsoft Learn also accepts the Multifactor authentication strength." }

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
                elseif ($overlap -and $Policy.id -in @($overlap.FirstPolicies.id)) { 'No, it blocks the remediation' }
                elseif ($Policy.id -in @($parts | ForEach-Object { $_.Counted.id })) { 'Yes' }
                elseif ($narrowedNames.Contains([string]$Policy.id)) { 'No, only part of the sign-ins' }
                else { 'No' }
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Applies to' = $levels -join '; '; Requires = $requires -join ', '; 'Sign-in frequency' = $frequency; 'Meets recommendation' = $meets }
        }
        $shown = @($userRiskPolicies + $signInRiskPolicies | Sort-Object id -Unique | Sort-Object displayName)
        $rows = @($shown | ForEach-Object { Get-RiskRow $_ })
        # A null coverage result has no rows, so each part's rows are read only when that coverage exists.
        $coverageRows = @(foreach ($part in @($parts | Where-Object { $_.Coverage })) {
                $part.Coverage.Rows | Where-Object { $_ } | ForEach-Object { $_ | Add-Member -NotePropertyName Risk -NotePropertyValue $part.Risk -PassThru -Force }
            })
        $table = @($rows) + @($coverageRows)

        if ($problems.Count -gt 0) {
            $blocking = @($blocking | Where-Object { -not $overlap -or $_.id -notin @($overlap.FirstPolicies.id) })
            $blockText = if ($blocking.Count -gt 0) { " $(Format-CAInvCount $blocking.Count 'policy' 'policies') $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }) at high user risk: that stops the user, but Microsoft recommends risk remediation." } else { '' }
            return Complete-CAInvTest -Passed $false -Summary ('Risk-based Conditional Access is incomplete, so not every risky user and sign-in is stopped and remediated automatically: ' + ($problems -join '; ') + ".$blockText$unread$notes$(Get-CAInvSessionControlFact)") -Table $table -MaxRows 60 -Expected 'A policy that is on requires risk remediation or a password change at high user risk, and a separate policy that is on requires MFA or blocks at medium and high sign-in risk. Neither policy combines both risks or is limited to part of the sign-ins. Together they cover all resources and include every enabled user; only emergency accounts and external users are left out. No user is blocked and also has to remediate.' -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $shown
        }
        if ($users.Count -eq 0) {
            return Complete-CAInvTest -Skipped -SkipReason 'No users in scope' -Summary 'No enabled internal user was read (external users are left out), so the coverage of the risk policies is not measured.'
        }
        $skippedCoverage = @($parts | ForEach-Object { $_.Coverage } | Where-Object { $_ -and $_.Verdict -eq 'Skipped' })
        if ($skippedCoverage.Count -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "The recommended risk policies exist, but their coverage could not be fully measured. $(@($skippedCoverage | ForEach-Object { $_.Summary } | Select-Object -Unique) -join ' ')" -Table $table -MaxRows 60
        }
        if ($overlap -and $overlap.Unread -gt 0) {
            return Complete-CAInvTest -Skipped -Summary "The recommended risk policies exist, but for $(Format-CAInvCount $overlap.Unread 'user') it is not known whether they are blocked at high user risk instead of remediated: a group or role of the policies could not be read." -Table $table -MaxRows 60
        }
        $coverageNotes = @($parts | ForEach-Object { $_.Coverage.Note } | Select-Object -Unique) -join ''
        Complete-CAInvTest -Passed $true -Summary "The recommended risk policies are in place: $(Format-CAInvCount $userPart.Counted.Count 'user risk policy' 'user risk policies') and $(Format-CAInvCount $signInCounted.Count 'sign-in risk policy' 'sign-in risk policies'). Together they include every enabled user except external users, on all resources.$coverageNotes$notes$(Get-CAInvSessionControlFact)" -Table $table -MaxRows 60 -AffectedObjects $shown -AffectedObjectType ConditionalAccess -Evidence $shown
    }
    catch { Complete-CAInvTest -Investigate -Summary "Risk-based CA policies could not be read: $($_.Exception.Message)" -Expected 'The licenses, Conditional Access policies and users can be read.' }
}
