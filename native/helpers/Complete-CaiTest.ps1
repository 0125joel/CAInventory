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
                ($engineSkipId -and $skipId -like "$engineSkipId*")) {
                throw $caught
            }
        }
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
            Add-MtTestResultDetail -Result $detail -SkippedBecause Custom -SkippedCustomReason $Summary
            return $null
        }
        'Verdict' {
            Add-MtTestResultDetail -Result $detail
            return $Passed
        }
    }
}
