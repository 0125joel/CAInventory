function Test-MpCAInvGovern04 {
    [MaesterTest(Id='MP.CA.Inv.Govern-04',Title='Expiring Microsoft functionality',Product='entra',Feature='conditional-access',Area='infrastructure',ResourceType='Tenant',Severity='Medium',UserImpact='Medium',ImplementationCost='Medium',Mitre='None',Service='None',Tag='Govern',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $config = Read-CAInvConfig 'lifecycle-dates'
        $items = @(Get-CAInvProperty $config 'items' @())
        if ($items.Count -eq 0) { throw 'The lifecycle date catalog is missing or empty.' }
        $warnDays = Get-CAInvProperty $config 'warnWithinDays'
        if ($null -eq $warnDays -or [int]$warnDays -lt 0) { throw 'The lifecycle warning window is missing or invalid.' }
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
            return Complete-CAInvTest -Investigate -Summary "$($review.Count) lifecycle dates have passed or fall within $warnDays days. The source catalog's related-check applicability rules are not inferred by this inventory; confirm each item against the tenant before treating it as a finding." -Evidence $review.ToArray()
        }
        Complete-CAInvTest -Passed $true -Summary "No catalog lifecycle date has passed or falls within the configured $warnDays-day review window. This checks only the catalog's dates."
    }
    catch { Complete-CAInvTest -Investigate -Summary "Microsoft functionality lifecycle dates could not be assessed: $($_.Exception.Message)" }
}
