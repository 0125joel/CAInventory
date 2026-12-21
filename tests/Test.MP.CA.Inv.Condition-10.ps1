function Test-MpCAInvCondition10 {
    [MaesterTest(Id='MP.CA.Inv.Condition-10',Title='CA policy blocks legacy authentication',Product='entra',Feature='conditional-access',Area='authentication',ResourceType='ConditionalAccessPolicy',Severity='High',UserImpact='Medium',ImplementationCost='Low',Mitre=('T1078.004','T1110.003'),Control=('cis-m365:5.2.2.3','cisa-scuba:MS.AAD.1.1'),Service='Graph',Tag='Condition',HelpUrl='https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-legacy-authentication',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $policies = @(Read-CAInvGraph 'identity/conditionalAccess/policies')
        $legacyTypes = @('exchangeActiveSync', 'other')
        # Microsoft's template targets all resources. For Exchange ActiveSync, Learn says Exchange Online should be the only app, so that counts too.
        # Excluded users and groups are not judged.
        function Get-CoveredType($Policy) {
            $whole = (Test-CAInvPolicyIncludesApplication -Policy $Policy -Application 'All') -and
                @(Get-CAInvProperty $Policy 'conditions.applications.excludeApplications' @() | Where-Object { $_ }).Count -eq 0
            $exchange = Test-CAInvPolicyIncludesApplication -Policy $Policy -Application '00000002-0000-0ff1-ce00-000000000000'
            @(@(Get-CAInvProperty $Policy 'conditions.clientAppTypes' @()) | Where-Object { $_ -in $legacyTypes -and ($whole -or ($_ -eq 'exchangeActiveSync' -and $exchange)) } | Sort-Object -Unique)
        }
        $blocking = @($policies | Where-Object {
            $_.state -eq 'enabled' -and
            @(Get-CAInvProperty $_ 'conditions.users.includeUsers' @()) -contains 'All' -and
            @(@(Get-CAInvProperty $_ 'conditions.clientAppTypes' @()) | Where-Object { $_ -in @('exchangeActiveSync', 'other') }).Count -gt 0 -and
            @(Get-CAInvProperty $_ 'grantControls.builtInControls' @()) -contains 'block'
        })
        # A block for one authentication flow, location, platform or risk level leaves the other legacy sign-ins open.
        $narrowed = @($blocking | Where-Object { @(Get-CAInvPolicyNarrowing -Policy $_ -Allow 'ClientApps').Count -gt 0 })
        $blocking = @($blocking | Where-Object { $_ -notin $narrowed })
        # A policy that blocks legacy clients only on part of the resources is listed with the narrowed ones.
        $partial = @($blocking | Where-Object { @(Get-CoveredType $_).Count -eq 0 })
        $blocking = @($blocking | Where-Object { $_ -notin $partial })
        if ($blocking.Count -eq 0) {
            $summary = 'No policy that is on blocks legacy authentication for all users, so legacy clients such as IMAP, POP and SMTP can still sign in without MFA.'
            $expected = 'A policy that is on blocks Exchange ActiveSync clients and other legacy clients for all users, without another condition. Exclude only your emergency accounts.'
            if ($narrowed.Count -eq 0 -and $partial.Count -eq 0) { return Complete-CAInvTest -Passed $false -Summary $summary -Expected $expected }
            $rows = @()
            if ($narrowed.Count -gt 0) {
                $finding = Get-CAInvNarrowedFinding -Policies $narrowed -Allow 'ClientApps' -Singular 'blocks legacy clients' -Plural 'block legacy clients'
                $summary += " $($finding.Summary)"
                $rows += @($finding.Rows)
            }
            if ($partial.Count -gt 0) {
                $summary += " $(Format-CAInvCount $partial.Count 'policy' 'policies') $(if ($partial.Count -eq 1) { 'blocks' } else { 'block' }) legacy clients, but only for part of the resources."
                $rows += @($partial | Sort-Object displayName | ForEach-Object { $row = Get-CAInvPolicyRow -Policy $_; [pscustomobject]@{ Policy = $row.Policy; State = $row.State; 'Narrowed by' = 'part of the resources' } })
            }
            $both = @($narrowed) + @($partial)
            return Complete-CAInvTest -Passed $false -Summary $summary -Table $rows -Expected $expected -AffectedObjects $both -AffectedObjectType ConditionalAccess -Evidence $both
        }
        $policyRows = @($blocking | Sort-Object displayName | ForEach-Object {
            $row = Get-CAInvPolicyRow -Policy $_
            $types = @(Get-CoveredType $_)
            $covers = @(@(if ('exchangeActiveSync' -in $types) { 'Exchange ActiveSync' }; if ('other' -in $types) { 'Other legacy clients' }))
            [pscustomobject]@{ Policy = $row.Policy; State = $row.State; Blocks = $covers -join ', ' }
        })
        # Microsoft's template blocks both legacy client types; blocking only one leaves the other way in.
        $blockedTypes = @($blocking | ForEach-Object { Get-CoveredType $_ } | Sort-Object -Unique)
        if ($blockedTypes.Count -lt 2) {
            $missing = if ('other' -in $blockedTypes) { 'Exchange ActiveSync clients' } else { 'other legacy clients such as IMAP, POP and SMTP' }
            return Complete-CAInvTest -Passed $false -Summary "Legacy authentication is only partly blocked: no policy that is on blocks $missing for all users, so those clients can still sign in without MFA." -Table $policyRows -Expected 'Policies that are on block both Exchange ActiveSync clients and other legacy clients for all users. Exclude only your emergency accounts.' -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking
        }
        $signins = @(Read-CAInvSignIn)
        $days = [int](Get-MtSetting -Name 'CAInventory.LookbackDays' -Default 90)
        $impactDays = [int](Get-MtSetting -Name 'CAInventory.ImpactLookbackDays' -Default 14)
        if ($impactDays -lt 1 -or $impactDays -gt 30) { throw 'CAInventory.ImpactLookbackDays must be a whole number of days between 1 and 30.' }
        # Microsoft Learn (Block legacy authentication with Conditional Access, step 5) also checks the non-interactive sign-ins.
        $nonInteractive = @()
        $nonInteractiveError = $null
        $nonInteractiveEmpty = $false
        try {
            $read = Read-CAInvLegacyNonInteractiveSignIn -Days $impactDays
            $nonInteractive = @($read.Rows)
            $nonInteractiveEmpty = -not $read.HasData
        }
        catch {
            if (-not (Test-CAInvReadError $_)) { throw }
            $nonInteractiveError = $_.Exception.Message
        }
        if ($signins.Count -eq 0 -and $nonInteractiveEmpty) {
            return Complete-CAInvTest -Skipped -SkipReason 'No sign-ins returned' -Summary 'A policy blocks legacy authentication, but no sign-ins were returned, so it is unclear whether legacy clients still get in.' -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking
        }
        $legacy = @(Get-CAInvSuccessfulLegacySignIn -SignIn $signins) + @(Get-CAInvSuccessfulLegacySignIn -SignIn $nonInteractive)
        if ($legacy.Count -gt 0) {
            # A sign-in after the last change to a policy that blocks its client type may have got past the block; an older one proves nothing.
            $enforced = @($blocking | Where-Object { -not (Get-CAInvProperty $_ 'caiInvPromoted' $false) })
            $typeNames = @{ exchangeActiveSync = 'Exchange ActiveSync'; other = 'other legacy clients' }
            # A condensed row carries its newest time; with CAInvTimes count only the sign-ins after the change.
            function Measure-After($rows, $since) {
                $n = 0
                foreach ($row in @($rows)) {
                    $times = Get-CAInvProperty $row 'CAInvTimes' $null
                    if ($null -ne $times) { foreach ($ticks in $times) { if ($ticks -gt $since.Ticks) { $n++ } } }
                    elseif (([datetimeoffset]$row.createdDateTime).UtcDateTime -gt $since) { $n += Measure-CAInvSignIn @($row) }
                }
                $n
            }
            function Get-LegacyType($signIn) { if (([string](Get-CAInvProperty $signIn 'clientAppUsed' '')).Trim() -eq 'Exchange ActiveSync') { 'exchangeActiveSync' } else { 'other' } }
            $minimumAge = [timespan]::FromDays(7)
            $states = @{}
            foreach ($type in 'exchangeActiveSync', 'other') {
                $ofType = @($legacy | Where-Object { (Get-LegacyType $_) -eq $type })
                if ($ofType.Count -eq 0) { continue }
                $blockers = @($enforced | Where-Object { $type -in @(Get-CoveredType $_) })
                if ($blockers.Count -eq 0) { $states[$type] = [pscustomobject]@{ State = 'not on'; Since = $null; After = @() }; continue }
                $stamps = @($blockers | ForEach-Object { $stamp = Get-CAInvProperty $_ 'modifiedDateTime'; if (-not $stamp) { $stamp = Get-CAInvProperty $_ 'createdDateTime' }; if ($stamp) { ([datetimeoffset]$stamp).UtcDateTime } })
                if ($stamps.Count -eq 0) { $states[$type] = [pscustomobject]@{ State = 'no date'; Since = $null; After = @() }; continue }
                $since = @($stamps | Sort-Object)[0]
                $after = @($ofType | Where-Object { ([datetimeoffset]$_.createdDateTime).UtcDateTime -gt $since })
                $state = if ($after.Count -gt 0) { 'after' } elseif (([datetime]::UtcNow - $since) -lt $minimumAge) { 'recent' } else { 'before' }
                $states[$type] = [pscustomobject]@{ State = $state; Since = $since; After = $after }
            }
            $rows = @($legacy | Group-Object { [string](Get-CAInvProperty $_ 'clientAppUsed' '') } | Sort-Object { Measure-CAInvSignIn $_.Group } -Descending | ForEach-Object {
                $info = $states[(Get-LegacyType $_.Group[0])]
                $afterRows = @(if ($info.Since) { $_.Group | Where-Object { ([datetimeoffset]$_.createdDateTime).UtcDateTime -gt $info.Since } })
                [pscustomobject]@{ 'Client app' = $_.Name; 'Sign-ins' = Measure-CAInvSignIn $_.Group; 'After the block' = $(if ($info.Since) { Measure-After $afterRows $info.Since } else { 0 }) }
            })
            $total = "$(Format-CAInvCount (Measure-CAInvSignIn $legacy) 'successful sign-in') came from legacy clients"
            $evidence = @(ConvertTo-CAInvSignInEvidence $legacy)
            function Get-TypeWithState($name) { @($states.Keys | Where-Object { $states[$_].State -eq $name } | Sort-Object) }
            function Format-BlockDate($keys) { (@($keys | ForEach-Object { "$($typeNames[$_]), last change $($states[$_].Since.ToString('yyyy-MM-dd'))" }) -join ', ') }
            $afterTypes = Get-TypeWithState 'after'
            if ($afterTypes.Count -gt 0) {
                $afterCount = 0; foreach ($t in $afterTypes) { $afterCount += Measure-After $states[$t].After $states[$t].Since }
                return Complete-CAInvTest -Passed $false -Summary "$(Format-CAInvCount $afterCount 'successful sign-in') came from legacy clients after the last change to a policy that blocks them ($(Format-BlockDate $afterTypes)). Check the policy exclusions." -Table $rows -Expected 'No successful legacy sign-in after the last change to the blocking policy.' -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $evidence
            }
        if ($nonInteractiveError) { return Complete-CAInvTest -Skipped -SkipReason 'Non-interactive sign-ins not read' -Summary "The non-interactive sign-in log could not be read, so legacy use after the block is not established: $nonInteractiveError" -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking }
        if ($nonInteractiveEmpty) { return Complete-CAInvTest -Skipped -SkipReason 'No non-interactive sign-ins returned' -Summary "The non-interactive log returned no sign-ins for the last $impactDays days, so legacy use after the block is not established." -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking }
            if ((Get-TypeWithState 'no date').Count -gt 0) {
                return Complete-CAInvTest -Skipped -SkipReason 'Date of the block not known' -Summary "$total, but the policy that blocks them has no date, so it is unclear whether they came after the block." -Table $rows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $evidence
            }
            $recent = Get-TypeWithState 'recent'
            if ($recent.Count -gt 0) {
                $latest = @($recent | ForEach-Object { $states[$_].Since } | Sort-Object -Descending)[0]
                return Complete-CAInvTest -Skipped -SkipReason 'Block is too new' -Summary "$total. The policy changed on $($latest.ToString('yyyy-MM-dd')), less than 7 days ago, and all legacy sign-ins are from before it. Run the check again after 7 days." -Table $rows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $evidence
            }
            if ((Get-TypeWithState 'not on').Count -gt 0) {
                return Complete-CAInvTest -Passed $true -Summary "Policies block legacy authentication for all users. $total, because the block is not fully on yet: at least one policy is still in report-only. Logs read: interactive, last $days days; non-interactive, last $impactDays days." -Table $rows -Evidence $evidence
            }
            return Complete-CAInvTest -Passed $true -Summary "Policies that are on block legacy authentication for all users. $total, all before the last change to the policy that blocks them ($(Format-BlockDate @($states.Keys | Sort-Object))). Logs read: interactive, last $days days; non-interactive, last $impactDays days." -Table $rows -Evidence $evidence
        }
        if ($nonInteractiveError) { return Complete-CAInvTest -Skipped -SkipReason 'Non-interactive sign-ins not read' -Summary "The non-interactive sign-in log could not be read, so legacy use after the block is not established: $nonInteractiveError" -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking }
        if ($nonInteractiveEmpty) { return Complete-CAInvTest -Skipped -SkipReason 'No non-interactive sign-ins returned' -Summary "The non-interactive log returned no sign-ins for the last $impactDays days, so legacy use after the block is not established." -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking }
        Complete-CAInvTest -Passed $true -Summary "$(Format-CAInvCount $blocking.Count 'policy' 'policies') that $(if ($blocking.Count -eq 1) { 'is' } else { 'are' }) on $(if ($blocking.Count -eq 1) { 'blocks' } else { 'block' }) legacy authentication for all users, and no legacy client signed in successfully. Logs read: interactive, last $days days; non-interactive, last $impactDays days." -Table $policyRows -AffectedObjects $blocking -AffectedObjectType ConditionalAccess -Evidence $blocking
    }
    catch { Complete-CAInvTest -Investigate -Summary "Legacy blocking could not be assessed: $($_.Exception.Message)" }
}
