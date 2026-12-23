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
            $rows = @($review | Sort-Object Date | ForEach-Object {
                $item = $_
                $gaps = @($item.RelatedCheckIds | Where-Object { $verdicts[$_].Status -eq 'Gap' })
                $undecided = @($item.RelatedCheckIds | Where-Object { $verdicts[$_].Status -notin @('Gap', 'Ready') })
                [pscustomobject]@{
                    Date = $item.Date
                    Change = $item.Label
                    'Related check failed' = $(if ($gaps.Count -gt 0) { "Yes: $($gaps -join ', ')" } elseif ($undecided.Count -gt 0) { "Not known: $($undecided -join ', ') gave no verdict" } else { 'No' })
                    'Related checks' = $item.RelatedCheckIds
                    Days = $(if ($item.DaysFromToday -lt 0) { "Passed $(Format-CAInvCount (-$item.DaysFromToday) 'day') ago" } elseif ($item.DaysFromToday -eq 0) { 'Today' } else { "In $(Format-CAInvCount $item.DaysFromToday 'day')" })
                }
            })
            $lead = "$(Format-CAInvCount $review.Count 'Microsoft change') $(if ($review.Count -eq 1) { 'has' } else { 'have' }) happened or happen within $warnDays days"
            $hit = @($rows | Where-Object 'Related check failed' -like 'Yes*').Count
            $open = @($rows | Where-Object 'Related check failed' -like 'Not known*').Count
            $openNote = if ($open -gt 0) { " For $open it is not known, because a related check gave no verdict." } else { '' }
            if ($hit -gt 0) {
                return Complete-CAInvTest -Passed $false -Summary "$lead, and for $hit of them a related check failed in this tenant.$openNote" -Table $rows -Expected 'No check that is related to a past or coming Microsoft change fails.' -Evidence $review
            }
            if ($stale) { return Complete-CAInvTest -Investigate -Summary "$lead. $stale$openNote" -Table $rows -Expected $staleExpected -Evidence $review }
            if ($open -gt 0) { return Complete-CAInvTest -Skipped -SkipReason 'Related checks gave no verdict' -Summary "$lead.$openNote No related check failed for the others." -Table $rows -Evidence $review }
            return Complete-CAInvTest -Passed $true -Summary "$lead, and no related check failed in this tenant." -Table $rows -Evidence $review
        }
        if ($stale) { return Complete-CAInvTest -Investigate -Summary "No Microsoft change date in the catalog has passed or falls within the next $warnDays days. $stale" -Expected $staleExpected }
        Complete-CAInvTest -Passed $true -Summary "No Microsoft change date in the catalog has passed or falls within the next $warnDays days."
    }
    catch { Complete-CAInvTest -Investigate -KeepOnError -Summary "Microsoft functionality lifecycle dates could not be assessed: $($_.Exception.Message)" }
}
