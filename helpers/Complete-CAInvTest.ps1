function Complete-CAInvTest {
    [CmdletBinding(DefaultParameterSetName = 'Verdict')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Verdict')]
        [bool] $Passed,
        [Parameter(Mandatory, ParameterSetName = 'Investigate')]
        [switch] $Investigate,
        # An error is itself the finding: the pack's own catalog, the report, or a manual check that reads context.
        [Parameter(ParameterSetName = 'Investigate')]
        [switch] $KeepOnError,
        [Parameter(Mandatory, ParameterSetName = 'Skipped')]
        [switch] $Skipped,
        # Short reason for a skip; the summary then becomes the result text. Without it both are the summary.
        [Parameter(ParameterSetName = 'Skipped')]
        [string] $SkipReason,
        # One or two sentences in plain language: the outcome with its numbers. Caveats belong in the test's .md.
        [Parameter(Mandatory)]
        [string] $Summary,
        # Rows for the finding table, with readable names instead of ids. Property order sets the columns.
        [AllowNull()]
        [object[]] $Table,
        # What would have passed. Shown on Failed and Investigate, so an empty table still says what to build.
        [string] $Expected,
        # Directory objects the finding is about (Graph objects with id and displayName). Maester records them as
        # affected objects, which also lets it redact user names, and lists them with portal links.
        [AllowNull()]
        [object[]] $AffectedObjects,
        [ValidateSet('ConditionalAccess', 'Users', 'Groups', 'Devices')]
        [string] $AffectedObjectType,
        [int] $MaxRows = 20,
        # Raw data, shown below the finding for whoever wants every field.
        [AllowNull()]
        [object[]] $Evidence,
        # Rows about the policies behind the finding, in a table of their own above -Table.
        [AllowNull()]
        [object[]] $PolicyTable,
        # Rows about the users, in a table of their own below -Table, for a check whose -Table is about something else.
        [AllowNull()]
        [object[]] $UserTable,
        # Label -> one short sentence, for a fact that fits no table. Shown below the tables.
        [AllowNull()]
        [System.Collections.IDictionary] $Fact,
        # Investigate because of something that nobody could read, such as which apps a filter matches: it proves no gap.
        [switch] $Undecided,
        # The How to fix tab for this result (Format-CAInvFix). Without it the tab shows the text of the test's .md.
        [string] $Fix
    )

    # Skipping throws. When a test skips from inside its try block, its catch must not turn that skip into an
    # Investigate result, so re-raise a skip record that the calling catch block is handling.
    if ($PSCmdlet.ParameterSetName -eq 'Investigate') {
        $caught = Get-Variable -Name '_' -Scope 1 -ValueOnly -ErrorAction SilentlyContinue
        if ($caught -is [System.Management.Automation.ErrorRecord]) {
            $skipId = $caught.FullyQualifiedErrorId
            $engineSkipId = try { [string][Maester.Engine.MtSession]::SkipErrorId } catch { $null }
            if ($skipId -in @('PesterTestSkipped', 'PesterTestInconclusive', 'PesterTestPending') -or
                $skipId -like 'CAInvCaptureSkip*' -or
                ($engineSkipId -and $skipId -like "$engineSkipId*")) {
                throw $caught
            }
            # Data that could not be read or was incomplete, also without a connection to Azure or Log Analytics, is
            # Investigate and Undecided (decision 31 December 2026): the
            # check could not decide, and no gap is proven. Any other error is a fault in the check: that must stay
            # visible, so it stays Investigate with the error text in the summary.
            if (-not $KeepOnError) {
                if (Test-CAInvReadError -ErrorRecord $caught) { $Undecided = $true }
                else {
                    Write-CAInvTrace "check error $($caught.Exception.Message) at $([System.IO.Path]::GetFileName([string]$caught.InvocationInfo.ScriptName)):$($caught.InvocationInfo.ScriptLineNumber)"
                    $Summary += ' This is an error in the check itself, not a finding about your tenant.'
                    if ($Fix) { $Fix = 'Nothing to fix in your tenant: the check itself failed. Report the error in the finding at https://github.com/0125joel/CAInventory/issues.' }
                }
            }
        }
    }

    # A check that read the policy list under a target set: say so, and say when a pass is not enforced yet.
    $kind = $PSCmdlet.ParameterSetName
    # The license rule (checkids.json, field license): a license that the tenant does not have makes the check not applicable.
    # It replaces the result before the target set and the unknown settings, which would only rewrite a result that does not apply.
    $licenseSkip = if ($kind -ne 'Skipped') { Get-CAInvMissingLicense }
    if ($licenseSkip) {
        $kind = 'Skipped'
        $SkipReason = $licenseSkip.SkipReason
        $Summary = $licenseSkip.Summary
        $Fix = $licenseSkip.Fix
        $Expected = $null; $Table = $null; $PolicyTable = $null; $UserTable = $null; $Fact = $null
        $AffectedObjects = $null; $Undecided = $false
    }
    $note = ''
    # Taken now: an evaluation that starts below reads the policies again and keeps its own.
    $unknownUse = $script:CAInvUnknownUse
    $script:CAInvUnknownUse = $null
    if (-not $script:CAInvRealState) {
        $use = $script:CAInvPolicyUse
        $script:CAInvPolicyUse = $null
        # Report-01 reports that its pages are attached; that skip is not a verdict about the policies.
        if ($use -and -not $licenseSkip -and $use.CheckId -eq [string](Get-CAInvCurrentCheckId) -and [object]::ReferenceEquals($use.Token, (Get-CAInvRunToken)) -and
            -not ($use.CheckId -eq 'Report-01' -and $kind -eq 'Skipped')) {
            $outcome = Resolve-CAInvTargetSetOutcome -Use $use -Kind $kind -Passed $Passed -Summary $Summary -AffectedObjects $AffectedObjects -NoRealState:([bool]$script:CAInvCapture)
            $script:CAInvPolicyUse = $null
            # The target set can change the outcome; then the fix of the check itself no longer fits.
            if ($Fix -and ($outcome.Kind -ne $kind -or $outcome.Passed -ne $Passed)) { $Fix = $outcome.Summary }
            elseif ($Fix -and $outcome.Passed -and $outcome.Summary -cne $Summary) {
                $Fix = Format-CAInvFix -Goal $(if ($use.CheckId -eq 'Foundation-10') { 'decide for each policy that the finding names: switch it on, leave it in report-only or turn it off. Microsoft can switch it on by itself.' }
                    else { 'switch on the report-only policies that the finding names, after you checked their impact.' })
            }
            $kind = $outcome.Kind
            $Passed = $outcome.Passed
            $Summary = $outcome.Summary
            $note = $outcome.Note
        }
    }
    # A setting that this pack does not know may decide the result. Then a person has to say what it does.
    if ($unknownUse -and -not $script:CAInvWithoutUnknown -and -not $licenseSkip) {
        $unknown = Resolve-CAInvUnknownSetting -Use $unknownUse -Kind $kind -Passed $Passed -Summary $Summary
        if ($unknown) {
            $shown = [ordered]@{}
            # A pass does not rest on it, so there it is left out.
            if ($unknown.Changed -or -not ($kind -eq 'Verdict' -and $Passed)) { $shown[$(if (@($unknownUse.Items | Where-Object { $_.Path -ne 'conditions.planConflict' }).Count -eq 0) { 'Plan and rule' } else { 'Setting not known' })] = $unknown.Note }
            if ($Fact) { foreach ($label in $Fact.Keys) { $shown[$label] = $Fact[$label] } }
            $Fact = $shown
            if ($unknown.Changed) {
                $kind = 'Investigate'
                $Undecided = $true
                $Summary = $unknown.Summary
                $Fix = $unknown.Fix
            }
        }
    }
    if (-not $script:CAInvRealState -and -not $script:CAInvCapture) { Clear-CAInvOwnedReadCache -Force }

    $verdict = [pscustomobject]@{
        Kind    = $kind
        Passed  = if ($kind -eq 'Verdict') { $Passed } else { $null }
        Summary = $Summary
        Undecided = $kind -eq 'Investigate' -and [bool]$Undecided
        # An inventory records facts and gives no verdict, so a rollout wave does not wait for it. Any other skip still counts,
        # also one that the target set put in its place (the summary then differs).
        Inventory = $kind -eq 'Skipped' -and $SkipReason -eq 'Inventory, not a control.' -and $Summary -ceq $PSBoundParameters['Summary']
    }

    # Capture mode (Invoke-CAInvCheckVerdict): record the first verdict instead of writing a Maester result.
    if ($script:CAInvCapture) {
        if (-not $script:CAInvCapture.Verdict) { $script:CAInvCapture.Verdict = $verdict }
        if ($kind -eq 'Skipped') {
            # A skip ends the test, as it does under Maester.
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.Exception]::new("CAInvCaptureSkip: $Summary"), 'CAInvCaptureSkip', 'NotSpecified', $null)
        }
        if ($kind -eq 'Verdict') { return $Passed }
        return $null
    }

    # MP.CA.Inv.Report-01 needs the verdicts of the rollout checks. Keep this one for the rest of the run, so the
    # report reuses it instead of evaluating the check again. Recorded where capture mode records it, and only the
    # first, so both paths give the same verdict. Only within a known run: a verdict must never outlive it.
    $checkId = Get-CAInvCurrentCheckId
    if ($checkId) {
        $recorded = Get-CAInvRunStore -Name Verdict -RequireToken
        if ($null -ne $recorded -and -not $recorded.ContainsKey($checkId)) { $recorded[$checkId] = $verdict }
    }

    $outcome = if ($kind -eq 'Verdict') { if ($Passed) { 'Passed' } else { 'Failed' } } else { $kind }
    Complete-CAInvCheckTrace -Outcome $outcome -Reason $(if ($kind -eq 'Skipped') { if ($SkipReason) { "$SkipReason | $Summary" } else { $Summary } })

    # What a refused read needs is the second half of a long sentence: a line of its own keeps the conclusion short.
    $needs = ''
    if ($Summary -match "^(?s)(.*refused to return '[^']+' \(Forbidden\)\.) It needs (.+? with the license for it)\.(.*)$") {
        $Summary = "$($Matches[1])$($Matches[3])"
        $needs = $Matches[2]
    }
    $detail = $Summary
    if ($note) { $detail += "`n`n$note" }
    foreach ($rows in $PolicyTable, $Table, $UserTable) {
        $text = ConvertTo-CAInvMarkdownTable -Rows $rows -MaxRows $MaxRows
        if ($text) { $detail += "`n`n$text" }
    }
    if ($Fact) { foreach ($label in @($Fact.Keys | Where-Object { $Fact[$_] })) { $detail += "`n`n**${label}:** $($Fact[$label])" } }
    if ($needs) { $detail += "`n`n**The read needs:** $needs." }
    if ($Expected -and ($kind -eq 'Investigate' -or ($kind -eq 'Verdict' -and -not $Passed))) {
        $detail += "`n`n**Expected:** $Expected"
    }
    $allObjects = @($AffectedObjects | Where-Object { $_ })
    # A rule of a policy plan is not under Policies in the portal, so it gets no link there.
    $planRules = Get-CAInvRunStore -Name PlanRule
    $linkable = @($allObjects | Where-Object { $AffectedObjectType -ne 'ConditionalAccess' -or -not $planRules.ContainsKey([string](Get-CAInvProperty -InputObject $_ -Path 'id' -Default '')) })
    $graphObjects = @($linkable | Select-Object -First $MaxRows)
    # The longest name first: the name of one rule can be a part of the name of another.
    $text = "$detail`n$Fix"
    $named = @(foreach ($name in @($planRules.Values | ForEach-Object { [string]$_.displayName } | Sort-Object Length -Descending)) {
            $forms = @($name, (ConvertTo-CAInvMarkdownCell $name))
            if (@($forms | Where-Object { $text.Contains($_) }).Count -eq 0) { continue }
            foreach ($form in $forms) { $text = $text.Replace($form, '') }
            $name
        }) | Sort-Object
    if ($named) {
        $line = "**Policy plans:** $(Format-CAInvFixName $named) $(if (@($named).Count -eq 1) { 'is a rule of a policy plan' } else { 'are rules of policy plans' }). You find $(if (@($named).Count -eq 1) { 'it' } else { 'them' }) under **Entra ID** > **Conditional Access** > **Policy plans (Preview)**, not under **Policies**."
        $detail += "`n`n$line"
        if ($Fix) { $Fix += "`n`n$line" }
    }
    $linkType = if ($graphObjects.Count -gt 0 -and $AffectedObjectType) { $AffectedObjectType } else { $null }
    # Links help where there is something to fix; a passed result only names its proof in the table.
    if ($linkType -and $kind -ne 'Skipped' -and -not ($kind -eq 'Verdict' -and $Passed)) {
        # Maester lists every object. A long list of policies stops at ten; Maester still records the first MaxRows of them.
        $entra = if ($linkType -eq 'ConditionalAccess' -and $graphObjects.Count -gt 10) { [string](Get-CAInvProperty -InputObject (Get-MtSession) -Path 'AdminPortalUrl.Entra' -Default '') }
        $links = if ($entra) {
            (@($graphObjects | Select-Object -First 10 | ForEach-Object { "  - [$(ConvertTo-CAInvMarkdownCell ([string]$_.displayName))](${entra}#view/Microsoft_AAD_ConditionalAccess/PolicyBlade/policyId/$($_.id))" }) -join "`n") + "`n`nAnd $($linkable.Count - 10) more, under **Entra ID** > **Conditional Access** > **Policies**."
        }
        else { '%TestResult%' }
        $detail += "`n`n**Open in the portal:**`n`n$links"
    }
    if ($null -ne $Evidence -and $Evidence.Count -gt 0) {
        $json = ConvertTo-Json -InputObject @($Evidence) -Depth 30
        $json = $json.Replace([string][char]96, '\u0060')
        $detail += "`n`n**Raw data**`n`n" + '```json' + "`n$json`n" + '```'
    }
    $graph = @{}
    if ($linkType) { $graph = @{ GraphObjects = $graphObjects; GraphObjectType = $linkType } }
    if ($Fix) {
        $about = Get-CAInvTestAbout -CheckId $checkId
        if ($about) { $graph['Description'] = "$about`n`n## How to fix`n`n$Fix" }
    }
    switch ($kind) {
        'Investigate' {
            Add-MtTestResultDetail -Result $detail -Investigate @graph
            return $null
        }
        'Skipped' {
            $reason = if ($SkipReason) { $SkipReason } else { $Summary }
            Add-MtTestResultDetail -Result $detail -SkippedBecause Custom -SkippedCustomReason $reason @graph
            return $null
        }
        'Verdict' {
            Add-MtTestResultDetail -Result $detail @graph
            return $Passed
        }
    }
}

function Get-CAInvMissingLicense {
    <#
    .SYNOPSIS
    The license rule. Returns the result that a check gets when the tenant lacks a license it needs, or $null.
    .DESCRIPTION
    config/checkids.json lists per check the licenses it needs in the field license. Every entry is needed; an entry with
    '|' is met by one of its licenses. A license that was read and is absent makes the result Skipped. When the licenses
    cannot be read, nothing changes. Only the absent entries are named.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    Write-CAInvTrace 'helper Get-CAInvMissingLicense'
    $checkId = if ($script:CAInvCapture) { [string]$script:CAInvCapture.CheckId } else { [string](Get-CAInvCurrentCheckId) }
    if (-not $checkId) { return $null }
    $entry = @(Read-CAInvConfig -Name 'checkids' | ForEach-Object { $_.checks } | Where-Object { $_.checkId -eq $checkId }) | Select-Object -First 1
    $needed = @(Get-CAInvProperty -InputObject $entry -Path 'license' -Default @() | Where-Object { $_ })
    if ($needed.Count -eq 0) { return $null }
    try { $licenses = Get-CAInvLicense } catch { return $null }
    $capabilities = (Read-CAInvConfig -Name 'sku-license-map').capabilities
    $absent = [System.Collections.Generic.List[string]]::new()
    foreach ($need in $needed) {
        $options = @([string]$need -split '\|')
        if (@($options | Where-Object { $licenses.$_ }).Count -gt 0) { continue }
        $names = @($options | ForEach-Object { [string]$capabilities.$_.displayName })
        $absent.Add($names -join ' or ')
    }
    if ($absent.Count -eq 0) { return $null }
    $names = $absent -join ' and '
    [pscustomobject]@{
        SkipReason = "No $names license"
        Summary    = "$names $(if ($absent.Count -eq 1) { 'is' } else { 'are' }) not licensed in this tenant, so this check does not apply."
        Fix        = 'Nothing to fix: the check needs a license that the tenant does not have.'
    }
}

function Invoke-CAInvCheckVerdict {
    <#
    .SYNOPSIS
    Returns the verdict of a native MP.CA.Inv test as a rollout status, running it in capture mode if needed.
    .DESCRIPTION
    Used by MP.CA.Inv.Report-01 so the report status is produced by the same function as the test's own row. A
    check that already ran in the same Maester run is not run again; its recorded verdict is used.
    -NoReuse always evaluates the check: Report-01 uses it under a target policy set, because the recorded
    verdicts were measured on the real policy states, not on the target set.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]+-\d{2}$')] [string] $CheckId,
        [switch] $NoReuse
    )
    # A check that already ran in this Maester run left its verdict behind (Complete-CAInvTest). Evaluating it again
    # would repeat its reads, which take minutes for Auth-07 and Device-11 in a large tenant.
    # A verdict evaluated here is never recorded (capture mode returns before that), so one measured under the
    # target set cannot reach a later reader either.
    $recorded = if ($NoReuse) { $null } else { Get-CAInvRunStore -Name Verdict -RequireToken }
    $verdict = if ($null -ne $recorded -and $recorded.ContainsKey($CheckId)) { $recorded[$CheckId] } else { $null }
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    Write-CAInvTrace "rollout check $CheckId $(if ($verdict) { 'reused' } else { 'start' })"
    if (-not $verdict) {
        # A check in this mode can start another evaluation of itself (Resolve-CAInvUnknownSetting), so the outer one comes back.
        $outer = $script:CAInvCapture
        $script:CAInvCapture = [pscustomobject]@{ Verdict = $null; CheckId = $CheckId }
        try {
            $err = $null
            try { $null = Invoke-CAInvRolloutCheck -CheckId $CheckId }
            catch {
                if ($_.FullyQualifiedErrorId -like 'CAInvNoCheckFunction*') {
                    Write-CAInvTrace "rollout check $CheckId no test function"
                    return [pscustomobject]@{ CheckId = $CheckId; Status = 'Not assessed'; Summary = "No native test function for $CheckId." }
                }
                if ($_.FullyQualifiedErrorId -notlike 'CAInvCaptureSkip*') { $err = $_ }
            }
            $verdict = $script:CAInvCapture.Verdict
            if (-not $verdict) {
                Write-CAInvTrace "rollout check $CheckId no verdict seconds=$(Format-CAInvTraceSecond $watch) error=$($err.Exception.Message)"
                $why = if ($err) { "Evaluation error: $($err.Exception.Message)" } else { 'The test produced no verdict.' }
                return [pscustomobject]@{ CheckId = $CheckId; Status = 'Not assessed'; Summary = $why }
            }
        }
        finally { $script:CAInvCapture = $outer }
        Write-CAInvTrace "rollout check $CheckId done outcome=$(if ($verdict.Kind -eq 'Verdict') { if ($verdict.Passed) { 'Passed' } else { 'Failed' } } else { $verdict.Kind }) seconds=$(Format-CAInvTraceSecond $watch)"
    }
    $status = switch ($verdict.Kind) {
        'Verdict' { if ($verdict.Passed) { 'Ready' } else { 'Gap' } }
        'Investigate' { 'Review required' }
        'Skipped' { 'Not assessed' }
    }
    [pscustomobject]@{ CheckId = $CheckId; Status = $status; Summary = $verdict.Summary; Inventory = [bool]$verdict.Inventory; Undecided = [bool]$verdict.Undecided }
}

function Invoke-CAInvRolloutCheck {
    <#
    .SYNOPSIS
    Calls the native test function of a rollout check by a fixed name.
    .DESCRIPTION
    Static on purpose: Test-MtPack rates a command whose name is computed at run time as dynamic code. The list
    must contain every CheckId in config/rollout-waves.json, every related check in config/lifecycle-dates.json
    (MP.CA.Inv.Govern-04) and every check that reads the policy list, which can be evaluated a second time
    (Resolve-CAInvTargetSetOutcome, Resolve-CAInvUnknownSetting); a Pester test checks both.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $CheckId)
    switch ($CheckId) {
        'Auth-01' { Test-MpCAInvAuth01 }
        'Auth-02' { Test-MpCAInvAuth02 }
        'Auth-03' { Test-MpCAInvAuth03 }
        'Auth-04' { Test-MpCAInvAuth04 }
        'Auth-05' { Test-MpCAInvAuth05 }
        'Auth-06' { Test-MpCAInvAuth06 }
        'Auth-07' { Test-MpCAInvAuth07 }
        'Auth-08' { Test-MpCAInvAuth08 }
        'Auth-11' { Test-MpCAInvAuth11 }
        'Auth-12' { Test-MpCAInvAuth12 }
        'Auth-13' { Test-MpCAInvAuth13 }
        'Auth-19' { Test-MpCAInvAuth19 }
        'Auth-21' { Test-MpCAInvAuth21 }
        'Condition-01' { Test-MpCAInvCondition01 }
        'Condition-02' { Test-MpCAInvCondition02 }
        'Condition-03' { Test-MpCAInvCondition03 }
        'Condition-04' { Test-MpCAInvCondition04 }
        'Condition-05' { Test-MpCAInvCondition05 }
        'Condition-06' { Test-MpCAInvCondition06 }
        'Condition-07' { Test-MpCAInvCondition07 }
        'Condition-08' { Test-MpCAInvCondition08 }
        'Condition-10' { Test-MpCAInvCondition10 }
        'Condition-12' { Test-MpCAInvCondition12 }
        'Condition-13' { Test-MpCAInvCondition13 }
        'Condition-14' { Test-MpCAInvCondition14 }
        'Condition-15' { Test-MpCAInvCondition15 }
        'Condition-16' { Test-MpCAInvCondition16 }
        'Condition-17' { Test-MpCAInvCondition17 }
        'Condition-18' { Test-MpCAInvCondition18 }
        'Condition-20' { Test-MpCAInvCondition20 }
        'Condition-21' { Test-MpCAInvCondition21 }
        'Device-02' { Test-MpCAInvDevice02 }
        'Device-03' { Test-MpCAInvDevice03 }
        'Device-04' { Test-MpCAInvDevice04 }
        'Device-07' { Test-MpCAInvDevice07 }
        'Device-09' { Test-MpCAInvDevice09 }
        'Device-11' { Test-MpCAInvDevice11 }
        'Device-12' { Test-MpCAInvDevice12 }
        'Device-13' { Test-MpCAInvDevice13 }
        'Device-14' { Test-MpCAInvDevice14 }
        'Device-15' { Test-MpCAInvDevice15 }
        'Device-16' { Test-MpCAInvDevice16 }
        'Emergency-01' { Test-MpCAInvEmergency01 }
        'Emergency-02' { Test-MpCAInvEmergency02 }
        'Emergency-03' { Test-MpCAInvEmergency03 }
        'Emergency-05' { Test-MpCAInvEmergency05 }
        'Emergency-06' { Test-MpCAInvEmergency06 }
        'Emergency-07' { Test-MpCAInvEmergency07 }
        'Emergency-08' { Test-MpCAInvEmergency08 }
        'Emergency-10' { Test-MpCAInvEmergency10 }
        'Evidence-02' { Test-MpCAInvEvidence02 }
        'Evidence-07' { Test-MpCAInvEvidence07 }
        'Evidence-09' { Test-MpCAInvEvidence09 }
        'Foundation-01' { Test-MpCAInvFoundation01 }
        'Foundation-04' { Test-MpCAInvFoundation04 }
        'Foundation-05' { Test-MpCAInvFoundation05 }
        'Foundation-06' { Test-MpCAInvFoundation06 }
        'Foundation-07' { Test-MpCAInvFoundation07 }
        'Foundation-09' { Test-MpCAInvFoundation09 }
        'Foundation-10' { Test-MpCAInvFoundation10 }
        'Foundation-11' { Test-MpCAInvFoundation11 }
        'Foundation-12' { Test-MpCAInvFoundation12 }
        'Foundation-14' { Test-MpCAInvFoundation14 }
        'Foundation-15' { Test-MpCAInvFoundation15 }
        'Foundation-16' { Test-MpCAInvFoundation16 }
        'Foundation-17' { Test-MpCAInvFoundation17 }
        'Govern-01' { Test-MpCAInvGovern01 }
        'Identity-03' { Test-MpCAInvIdentity03 }
        'Identity-04' { Test-MpCAInvIdentity04 }
        'Identity-05' { Test-MpCAInvIdentity05 }
        'Identity-06' { Test-MpCAInvIdentity06 }
        'Identity-07' { Test-MpCAInvIdentity07 }
        'Identity-08' { Test-MpCAInvIdentity08 }
        'Identity-10' { Test-MpCAInvIdentity10 }
        'Identity-11' { Test-MpCAInvIdentity11 }
        'Identity-13' { Test-MpCAInvIdentity13 }
        'Identity-17' { Test-MpCAInvIdentity17 }
        'Identity-20' { Test-MpCAInvIdentity20 }
        'Identity-21' { Test-MpCAInvIdentity21 }
        'Identity-22' { Test-MpCAInvIdentity22 }
        'Identity-23' { Test-MpCAInvIdentity23 }
        'Identity-24' { Test-MpCAInvIdentity24 }
        'Identity-25' { Test-MpCAInvIdentity25 }
        'Identity-26' { Test-MpCAInvIdentity26 }
        'Identity-27' { Test-MpCAInvIdentity27 }
        'Identity-28' { Test-MpCAInvIdentity28 }
        default {
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.Exception]::new("No native test function for $CheckId."), 'CAInvNoCheckFunction', 'ObjectNotFound', $CheckId)
        }
    }
}

function Get-CAInvManualConfirmation {
    # Reads 'TestId=yyyy-MM-dd' entries from CAInventory.ManualConfirmations; a confirmation is valid for $ValidDays.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Id,
        [int] $ValidDays = 365
    )
    Write-CAInvTrace 'helper Get-CAInvManualConfirmation'
    $hint = " To record a completed review, add '$Id=yyyy-MM-dd' to CAInventory.ManualConfirmations."
    $entry = @(Get-MtSetting -Name 'CAInventory.ManualConfirmations' -Default @()) |
        Where-Object { ([string]$_ -split '=', 2)[0].Trim() -eq $Id } | Select-Object -Last 1
    if (-not $entry) { return [pscustomobject]@{ Valid = $false; Note = $hint } }
    $value = [string](([string]$entry -split '=', 2) | Select-Object -Skip 1 -First 1)
    $date = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not [datetime]::TryParseExact($value.Trim(), 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$date)) {
        return [pscustomobject]@{ Valid = $false; Note = " The confirmation '$entry' has no valid yyyy-MM-dd date.$hint" }
    }
    $age = ([datetime]::UtcNow.Date - $date.Date).Days
    $day = $date.ToString('yyyy-MM-dd')
    if ($age -lt 0) { return [pscustomobject]@{ Valid = $false; Note = " The confirmation date $day is in the future.$hint" } }
    if ($age -gt $ValidDays) { return [pscustomobject]@{ Valid = $false; Note = " The confirmation of $day is older than $ValidDays days and has expired.$hint" } }
    [pscustomobject]@{ Valid = $true; Date = $day; Expires = $date.AddDays($ValidDays).ToString('yyyy-MM-dd'); Note = '' }
}

function Get-CAInvAcceptedFinding {
    <#
    .SYNOPSIS
    The objects an organization accepted for one check, from CAInventory.AcceptedFindings.
    .DESCRIPTION
    An entry is 'TestId|object=yyyy-MM-dd', with the object as the check names it (a platform, an id or a display
    name) and the date of the decision. It is valid for 365 days: CIS asks to review exceptions every year.
    Names holds the valid objects; Note says which entries of this check are not valid, and why.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Id)
    Write-CAInvTrace 'helper Get-CAInvAcceptedFinding'
    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $invalid = [System.Collections.Generic.List[string]]::new()
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    foreach ($entry in @(Get-MtSetting -Name 'CAInventory.AcceptedFindings' -Default @())) {
        $text = [string]$entry
        $bar = $text.IndexOf('|')
        if ($bar -lt 1 -or $text.Substring(0, $bar).Trim() -ne $Id) { continue }
        $cut = $text.LastIndexOf('=')
        $name = if ($cut -gt $bar) { $text.Substring($bar + 1, $cut - $bar - 1).Trim() } else { '' }
        $date = [datetime]::MinValue
        if (-not $name -or -not [datetime]::TryParseExact($text.Substring($cut + 1).Trim(), 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, $styles, [ref]$date)) {
            $invalid.Add("'$text' is not 'TestId|object=yyyy-MM-dd'")
            continue
        }
        $age = ([datetime]::UtcNow.Date - $date.Date).Days
        if ($age -lt 0) { $invalid.Add("'$text' has a date in the future") }
        elseif ($age -gt 365) { $invalid.Add("'$text' is older than 365 days") }
        else { [void]$names.Add($name) }
    }
    [pscustomobject]@{
        Names = $names
        Note  = if ($invalid.Count -gt 0) { " Not counted in CAInventory.AcceptedFindings: $($invalid -join '; ')." } else { '' }
    }
}
