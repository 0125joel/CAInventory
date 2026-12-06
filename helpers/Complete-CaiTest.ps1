function Complete-CaiTest {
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
                $skipId -like 'CaiCaptureSkip*' -or
                ($engineSkipId -and $skipId -like "$engineSkipId*")) {
                throw $caught
            }
        }
    }

    # Capture mode (Invoke-CaiCheckVerdict): record the first verdict instead of writing a Maester result.
    if ($script:CaiCapture) {
        if (-not $script:CaiCapture.Verdict) {
            $script:CaiCapture.Verdict = [pscustomobject]@{
                Kind    = $PSCmdlet.ParameterSetName
                Passed  = if ($PSCmdlet.ParameterSetName -eq 'Verdict') { $Passed } else { $null }
                Summary = $Summary
            }
        }
        if ($PSCmdlet.ParameterSetName -eq 'Skipped') {
            # A skip ends the test, as it does under Maester.
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.Exception]::new("CaiCaptureSkip: $Summary"), 'CaiCaptureSkip', 'NotSpecified', $null)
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
            Add-MtTestResultDetail -Result $detail -SkippedBecause Custom -SkippedCustomReason $reason
            return $null
        }
        'Verdict' {
            Add-MtTestResultDetail -Result $detail
            return $Passed
        }
    }
}

function Invoke-CaiCheckVerdict {
    <#
    .SYNOPSIS
    Runs a native MP.CAI test function in capture mode and returns its verdict as a rollout status.
    .DESCRIPTION
    Used by MP.CAI.Report-01 so the report status is produced by the same function as the test's own row.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]+-\d{2}$')] [string] $CheckId)
    $script:CaiCapture = [pscustomobject]@{ Verdict = $null }
    try {
        $err = $null
        try { $null = Invoke-CaiRolloutCheck -CheckId $CheckId }
        catch {
            if ($_.FullyQualifiedErrorId -like 'CaiNoCheckFunction*') {
                return [pscustomobject]@{ CheckId = $CheckId; Status = 'Not assessed'; Summary = "No native test function for $CheckId." }
            }
            if ($_.FullyQualifiedErrorId -notlike 'CaiCaptureSkip*') { $err = $_ }
        }
        $verdict = $script:CaiCapture.Verdict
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
    finally { $script:CaiCapture = $null }
}

function Invoke-CaiRolloutCheck {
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
        'Auth-01' { Test-MpCaiAuth01 }
        'Auth-03' { Test-MpCaiAuth03 }
        'Auth-07' { Test-MpCaiAuth07 }
        'Auth-08' { Test-MpCaiAuth08 }
        'Auth-11' { Test-MpCaiAuth11 }
        'Auth-12' { Test-MpCaiAuth12 }
        'Condition-01' { Test-MpCaiCondition01 }
        'Condition-02' { Test-MpCaiCondition02 }
        'Condition-04' { Test-MpCaiCondition04 }
        'Condition-06' { Test-MpCaiCondition06 }
        'Device-02' { Test-MpCaiDevice02 }
        'Device-03' { Test-MpCaiDevice03 }
        'Device-04' { Test-MpCaiDevice04 }
        'Device-09' { Test-MpCaiDevice09 }
        'Device-11' { Test-MpCaiDevice11 }
        'Emergency-01' { Test-MpCaiEmergency01 }
        'Emergency-02' { Test-MpCaiEmergency02 }
        'Emergency-03' { Test-MpCaiEmergency03 }
        'Emergency-05' { Test-MpCaiEmergency05 }
        'Emergency-06' { Test-MpCaiEmergency06 }
        'Emergency-07' { Test-MpCaiEmergency07 }
        'Foundation-15' { Test-MpCaiFoundation15 }
        default {
            throw [System.Management.Automation.ErrorRecord]::new(
                [System.Exception]::new("No native test function for $CheckId."), 'CaiNoCheckFunction', 'ObjectNotFound', $CheckId)
        }
    }
}

function Get-CaiManualConfirmation {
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
