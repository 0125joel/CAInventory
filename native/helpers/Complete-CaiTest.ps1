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
