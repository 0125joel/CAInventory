function Complete-CAInvTest {
    [CmdletBinding(DefaultParameterSetName = 'Verdict')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Verdict')]
        [bool] $Passed,
        [Parameter(Mandatory, ParameterSetName = 'Investigate')]
        [switch] $Investigate,
        [Parameter(Mandatory, ParameterSetName = 'Skipped')]
        [switch] $Skipped,
        # Short reason for a skip; the summary then becomes the result text. Without it both are the summary.
        [Parameter(ParameterSetName = 'Skipped')]
        [string] $SkipReason,
        [Parameter(ParameterSetName = 'Skipped')]
        [ValidateSet('Custom', 'NotConnectedAzure')]
        [string] $SkippedBecause = 'Custom',
        [Parameter(Mandatory)]
        [string] $Summary,
        [AllowNull()]
        [object[]] $Evidence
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
            # A missing connection or data source means the check did not run: Skipped, not Investigate.
            if ($skipId -like 'CAInvNotConnectedAzure*') {
                return Complete-CAInvTest -Skipped -SkippedBecause NotConnectedAzure -Summary $Summary
            }
            if ($skipId -like 'CAInvNotConnectedLogAnalytics*') {
                return Complete-CAInvTest -Skipped -SkipReason 'Log Analytics not reachable: connect Azure (or CA.Inv.LogAnalytics).' -Summary $Summary
            }
            if ($skipId -like 'CAInvNoUsageSource*') {
                return Complete-CAInvTest -Skipped -SkipReason 'No Log Analytics usage source is available.' -Summary $Summary
            }
        }
    }

    # Capture mode (Invoke-CAInvCheckVerdict): record the first verdict instead of writing a Maester result.
    if ($script:CAInvCapture) {
        if (-not $script:CAInvCapture.Verdict) {
            $script:CAInvCapture.Verdict = [pscustomobject]@{
                Kind    = $PSCmdlet.ParameterSetName
                Passed  = if ($PSCmdlet.ParameterSetName -eq 'Verdict') { $Passed } else { $null }
                Summary = $Summary
            }
        }
        if ($PSCmdlet.ParameterSetName -eq 'Skipped') {
            # A skip ends the test, as it does under Maester.
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.Exception]::new("CAInvCaptureSkip: $Summary"), 'CAInvCaptureSkip', 'NotSpecified', $null)
        }
        if ($PSCmdlet.ParameterSetName -eq 'Verdict') { return $Passed }
        return $null
    }

    $detail = $Summary
    if ($null -ne $Evidence -and $Evidence.Count -gt 0) {
        $json = ConvertTo-Json -InputObject @($Evidence) -Depth 30
        $json = $json.Replace([string][char]96, '\u0060')
        $detail += "`n`n" + '```json' + "`n$json`n" + '```'
    }
    switch ($PSCmdlet.ParameterSetName) {
        'Investigate' {
            Add-MtTestResultDetail -Result $detail -Investigate
            return $null
        }
        'Skipped' {
            $reason = if ($SkipReason) { $SkipReason } else { $Summary }
            if ($SkippedBecause -eq 'NotConnectedAzure') {
                Add-MtTestResultDetail -Result $detail -SkippedBecause NotConnectedAzure
            }
            else { Add-MtTestResultDetail -Result $detail -SkippedBecause Custom -SkippedCustomReason $reason }
            return $null
        }
        'Verdict' {
            Add-MtTestResultDetail -Result $detail
            return $Passed
        }
    }
}

function Invoke-CAInvCheckVerdict {
    <#
    .SYNOPSIS
    Runs a native MP.CA.Inv test function in capture mode and returns its verdict as a rollout status.
    .DESCRIPTION
    Used by MP.CA.Inv.Report-01 so the report status is produced by the same function as the test's own row.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]+-\d{2}$')] [string] $CheckId)
    $script:CAInvCapture = [pscustomobject]@{ Verdict = $null }
    try {
        $err = $null
        try { $null = Invoke-CAInvRolloutCheck -CheckId $CheckId }
        catch {
            if ($_.FullyQualifiedErrorId -like 'CAInvNoCheckFunction*') {
                return [pscustomobject]@{ CheckId = $CheckId; Status = 'Not assessed'; Summary = "No native test function for $CheckId." }
            }
            if ($_.FullyQualifiedErrorId -notlike 'CAInvCaptureSkip*') { $err = $_ }
        }
        $verdict = $script:CAInvCapture.Verdict
        if (-not $verdict) {
            $why = if ($err) { "Evaluation error: $($err.Exception.Message)" } else { 'The test produced no verdict.' }
            return [pscustomobject]@{ CheckId = $CheckId; Status = 'Not assessed'; Summary = $why }
        }
        $status = switch ($verdict.Kind) {
            'Verdict' { if ($verdict.Passed) { 'Ready' } else { 'Gap' } }
            'Investigate' { 'Review required' }
            'Skipped' { 'Not assessed' }
        }
        [pscustomobject]@{ CheckId = $CheckId; Status = $status; Summary = $verdict.Summary }
    }
    finally { $script:CAInvCapture = $null }
}

function Invoke-CAInvRolloutCheck {
    <#
    .SYNOPSIS
    Calls the native test function of a rollout check by a fixed name.
    .DESCRIPTION
    Static on purpose: Test-MtPack rates a command whose name is computed at run time as dynamic code. The list
    must contain every CheckId in config/rollout-waves.json; a Pester test keeps them equal.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $CheckId)
    switch ($CheckId) {
        'Auth-01' { Test-MpCAInvAuth01 }
        'Auth-03' { Test-MpCAInvAuth03 }
        'Auth-07' { Test-MpCAInvAuth07 }
        'Auth-08' { Test-MpCAInvAuth08 }
        'Auth-11' { Test-MpCAInvAuth11 }
        'Auth-12' { Test-MpCAInvAuth12 }
        'Condition-01' { Test-MpCAInvCondition01 }
        'Condition-02' { Test-MpCAInvCondition02 }
        'Condition-04' { Test-MpCAInvCondition04 }
        'Condition-06' { Test-MpCAInvCondition06 }
        'Device-02' { Test-MpCAInvDevice02 }
        'Device-03' { Test-MpCAInvDevice03 }
        'Device-04' { Test-MpCAInvDevice04 }
        'Device-09' { Test-MpCAInvDevice09 }
        'Device-11' { Test-MpCAInvDevice11 }
        'Emergency-01' { Test-MpCAInvEmergency01 }
        'Emergency-02' { Test-MpCAInvEmergency02 }
        'Emergency-03' { Test-MpCAInvEmergency03 }
        'Emergency-05' { Test-MpCAInvEmergency05 }
        'Emergency-06' { Test-MpCAInvEmergency06 }
        'Emergency-07' { Test-MpCAInvEmergency07 }
        'Foundation-15' { Test-MpCAInvFoundation15 }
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
