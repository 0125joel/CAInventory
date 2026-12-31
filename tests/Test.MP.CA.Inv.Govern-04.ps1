function Test-MpCAInvGovern04 {
    [MaesterTest(Id='MP.CA.Inv.Govern-04',Title='No impact from expiring Microsoft functionality',Product='entra',Feature='conditional-access',Area='infrastructure',ResourceType='Tenant',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='Graph',Tag='Govern',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $config = Read-CAInvConfig 'lifecycle-dates'
        $items = @(Get-CAInvProperty $config 'items' @())
        if ($items.Count -eq 0) { throw 'The lifecycle date catalog is missing or empty.' }
        $warnDays = Get-CAInvProperty $config 'warnWithinDays'
        if ($null -eq $warnDays -or [int]$warnDays -lt 0) { throw 'The lifecycle warning window is missing or invalid.' }
        # The catalogue is our own list of Learn dates. A person records when it was last checked against Learn.
        $maxAgeDays = 180
        $rawReviewed = [string](Get-CAInvProperty $config 'reviewedOn' '')
        $reviewed = [datetime]::MinValue
        $stale = $null
        if (-not [datetime]::TryParseExact($rawReviewed, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$reviewed)) {
            $stale = "The catalogue has no valid review date (reviewedOn), so it is not known whether it holds the current Microsoft dates."
        }
        elseif (([datetime]::UtcNow.Date - $reviewed.Date).Days -gt $maxAgeDays) {
            $stale = "The catalogue was last reviewed on $rawReviewed, more than $maxAgeDays days ago, so newer Microsoft dates may be missing."
        }
        $staleExpected = 'config/lifecycle-dates.json is checked against Microsoft Learn at least every 180 days, and reviewedOn records the date.'
        $staleSteps = @(
            'Update the pack to the newest version.'
            'No newer version? Look on Microsoft Learn for new retirement and change dates yourself.'
            'Report the outdated catalog to the maintainers of the pack at https://github.com/0125joel/CAInventory/issues.'
            'Do you maintain your own copy of the pack? After your check, set `reviewedOn` in `config/lifecycle-dates.json` to that day, as `yyyy-MM-dd`.'
        )
        $staleGoal = 'check the Microsoft dates and record the review.'
        $staleFix = Format-CAInvFix -Goal $staleGoal -Steps $staleSteps
        $catalog = @(Read-CAInvConfig 'checkids' | ForEach-Object { $_.checks })
        $knownIds = @($catalog | ForEach-Object { [string]$_.checkId })
        $now = [datetime]::UtcNow.Date
        $review = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $items) {
            $id = [string](Get-CAInvProperty $item 'id' '')
            $label = [string](Get-CAInvProperty $item 'label' '')
            $rawDate = [string](Get-CAInvProperty $item 'date' '')
            $url = [string](Get-CAInvProperty $item 'learnUrl' '')
            $related = @(Get-CAInvProperty $item 'relatedCheckIds' @())
            $effect = [string](Get-CAInvProperty $item 'effect' '')
            if (-not $id -or -not $label -or -not $effect -or
                $url -notmatch '^https://learn\.microsoft\.com/' -or
                $related.Count -eq 0 -or @($related | Where-Object { $_ -notin $knownIds }).Count -gt 0) {
                throw "Lifecycle item '$id' has incomplete metadata or an unknown related check."
            }
            $date = [datetime]::MinValue
            if (-not [datetime]::TryParseExact($rawDate, 'yyyy-MM-dd',
                    [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref]$date)) {
                throw "Lifecycle item '$id' has an invalid date '$rawDate'."
            }
            $days = ($date.Date - $now).Days
            if ($days -lt 0 -or $days -le [int]$warnDays) {
                $review.Add([pscustomobject]@{
                    Id=$id; Label=$label; Date=$rawDate; DaysFromToday=$days
                    RelatedCheckIds=$related; Effect=$effect; LearnUrl=$url
                    Applicability='Not automatically established; confirm the related source conditions.'
                })
            }
        }
        if ($review.Count -gt 0) {
            # The related checks tell whether a change touches this tenant. One that already ran is not run again.
            $verdicts = @{}
            foreach ($checkId in @($review | ForEach-Object { $_.RelatedCheckIds } | Select-Object -Unique)) { $verdicts[$checkId] = Invoke-CAInvCheckVerdict -CheckId $checkId }
            # An inventory never gives a verdict, so a change does not wait for it. A change that names only inventories is judged by nobody.
            $judging = @($verdicts.Keys | Where-Object { -not $verdicts[$_].Inventory })
            # A related check with nothing to judge in this tenant is neither a gap nor an unknown.
            $settled = @('Gap', 'Ready', 'Nothing to judge')
            # A change whose judging checks all say Nothing to judge: nothing is proven good for it.
            function Test-NothingOnly($Item) {
                $judged = @($Item.RelatedCheckIds | Where-Object { $_ -in $judging })
                $judged.Count -gt 0 -and @($judged | Where-Object { $verdicts[$_].Status -ne 'Nothing to judge' }).Count -eq 0
            }
            $rows = @($review | Sort-Object Date | ForEach-Object {
                $item = $_
                $gaps = @($item.RelatedCheckIds | Where-Object { $verdicts[$_].Status -eq 'Gap' })
                $undecided = @($item.RelatedCheckIds | Where-Object { $_ -in $judging -and $verdicts[$_].Status -notin $settled })
                $onlyFacts = @($item.RelatedCheckIds | Where-Object { $_ -in $judging }).Count -eq 0
                [pscustomobject]@{
                    Date = $item.Date
                    Change = $item.Label
                    'Related check failed' = $(if ($gaps.Count -gt 0) { "Yes: $($gaps -join ', ')" } elseif ($undecided.Count -gt 0) { "Not known: $($undecided -join ', ') gave no verdict" } elseif ($onlyFacts) { "Not known: $($item.RelatedCheckIds -join ', ') only $(if ($item.RelatedCheckIds.Count -eq 1) { 'lists' } else { 'list' }) facts" } elseif (Test-NothingOnly $item) { "Nothing to judge: $($item.RelatedCheckIds -join ', ')" } else { 'No' })
                    'Related checks' = $item.RelatedCheckIds
                    Days = $(if ($item.DaysFromToday -lt 0) { "Passed $(Format-CAInvCount (-$item.DaysFromToday) 'day') ago" } elseif ($item.DaysFromToday -eq 0) { 'Today' } else { "In $(Format-CAInvCount $item.DaysFromToday 'day')" })
                }
            })
            $evidence = @([pscustomobject]@{ changes = $review.ToArray(); relatedCheckVerdicts = @($verdicts.Values); catalogReviewedOn = $rawReviewed })
            $facts = [ordered]@{}
            if ($stale) { $facts['Date catalog'] = $stale }
            $lead = "$(Format-CAInvCount $review.Count 'Microsoft change') $(if ($review.Count -eq 1) { 'has happened or happens' } else { 'have happened or happen' }) within $warnDays days"
            $hit = @($rows | Where-Object 'Related check failed' -like 'Yes*').Count
            $factsOnly = @($rows | Where-Object 'Related check failed' -like 'Not known: * facts').Count
            $open = @($rows | Where-Object 'Related check failed' -like 'Not known*').Count - $factsOnly
            $unjudged = @($review | ForEach-Object { $_.RelatedCheckIds } | Where-Object { $_ -in $judging -and $verdicts[$_].Status -notin $settled } | Select-Object -Unique)
            $nothingCount = @($review | Where-Object { Test-NothingOnly $_ }).Count
            $openNote = "$(if ($open -gt 0) { " For $open it is not known, because a related check gave no verdict." })$(if ($factsOnly -gt 0) { " For $factsOnly the related checks only list facts." })"
            # The checks of a change that no check judges: only a person can read their facts and decide.
            $factChecks = @($review | ForEach-Object { if (@($_.RelatedCheckIds | Where-Object { $_ -in $judging }).Count -eq 0) { $_.RelatedCheckIds } } | Sort-Object -Unique)
            if ($hit -gt 0) {
                $steps = @(
                    foreach ($item in @($review | Sort-Object Date)) {
                        $gaps = @($item.RelatedCheckIds | Where-Object { $verdicts[$_].Status -eq 'Gap' })
                        if ($gaps.Count -gt 0) { "For $(Format-CAInvFixName $item.Label) ($($item.Date)), open $(Format-CAInvFixName $gaps) in this report and follow its How to fix." }
                    }
                )
                if ($steps.Count -gt 6) { $steps = @($steps | Select-Object -First 5) + 'Do the same for the other changes marked **Yes** in the table.' }
                $fix = Format-CAInvFix -Goal 'make the related checks that failed pass.' -Steps $steps
                return Complete-CAInvTest -Passed $false -Summary "$lead, and for $hit of them a related check failed.$openNote" -Table $rows -Fact $facts -Expected 'No check that is related to a past or coming Microsoft change fails.' -Evidence $evidence -Fix $fix
            }
            if ($stale -and $unjudged.Count -gt 0) { $staleFix = Format-CAInvFix -Goal $staleGoal -Steps @($staleSteps + "Open $(Format-CAInvFixName $unjudged) in this report and solve why there is no verdict.") }
            if ($stale) { return Complete-CAInvTest -Investigate -Summary "$lead. The date catalog needs a review.$openNote" -Table $rows -Fact $facts -Expected $staleExpected -Evidence $evidence -Fix $staleFix }
            if ($nothingCount -eq $review.Count) { return Complete-CAInvTest -Skipped -NothingToJudge -SkipReason 'Nothing to judge' -Summary "$lead. The related checks have nothing to judge for each of them." -Table $rows -Evidence $evidence -Fix 'Nothing to fix: no related check has anything to judge in this tenant.' }
            if ($open + $factsOnly -gt 0) {
                $fix = if ($unjudged.Count -eq 0) { "Nothing to fix. For the changes marked **Not known**, read the facts in $(Format-CAInvFixName $factChecks) and decide yourself whether the change touches you." }
                else {
                    Format-CAInvFix -Goal 'find out whether the changes marked **Not known** touch you.' -Steps @(
                        "Open $(Format-CAInvFixName $unjudged) in this report, solve why there is no verdict and run the tests again."
                        if ($factChecks.Count -gt 0) { "Read the facts in $(Format-CAInvFixName $factChecks) and decide yourself: those checks never give a verdict." }
                    )
                }
                return Complete-CAInvTest -Skipped -SkipReason 'Related checks gave no verdict' -Summary "$lead.$openNote$(if ($review.Count -gt $open + $factsOnly) { ' No related check failed for the others.' })" -Table $rows -Evidence $evidence -Fix $fix
            }
            $passNote = if ($nothingCount -gt 0) { " For $(Format-CAInvCount $nothingCount 'change') there is nothing to judge, so it is not counted as passed." } else { '' }
            return Complete-CAInvTest -Passed $true -Summary "$lead, and no related check failed.$passNote" -Table $rows -Evidence $evidence -Fix 'Nothing to fix.'
        }
        $catalogEvidence = @([pscustomobject]@{ catalogReviewedOn = $rawReviewed; warnWithinDays = $warnDays; changes = $items })
        $none = "No Microsoft change date in the catalog has passed or falls within the next $warnDays days."
        if ($stale) { return Complete-CAInvTest -Investigate -Summary $none -Fact ([ordered]@{ 'Date catalog' = $stale }) -Expected $staleExpected -Evidence $catalogEvidence -Fix $staleFix }
        Complete-CAInvTest -Passed $true -Summary $none -Evidence $catalogEvidence -Fix 'Nothing to fix.'
    }
    catch { Complete-CAInvTest -Investigate -KeepOnError -Summary "Microsoft functionality lifecycle dates could not be assessed: $($_.Exception.Message)" -Fix (Format-CAInvFix -Goal 'let the check read its date catalog.' -Steps @('Install the pack again, or update it to the latest version.', 'If the result stays, report it at https://github.com/0125joel/CAInventory/issues.')) }
}
