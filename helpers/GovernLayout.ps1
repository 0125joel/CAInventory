function Get-CAInvPasswordRuleEvidence {
    <#
    .SYNOPSIS
    The Password Rule Settings object for the raw data, with the banned password terms replaced by their number.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Setting)
    Write-CAInvTrace 'helper Get-CAInvPasswordRuleEvidence'
    $values = @(foreach ($value in @($Setting.values)) {
            if ([string]$value.name -eq 'BannedPasswordList') {
                $terms = @(([string]$value.value) -split "`t" | Where-Object { $_.Trim() }).Count
                [pscustomobject]@{ name = $value.name; value = "$terms terms, not shown" }
            }
            else { $value }
        })
    [pscustomobject]@{ id = $Setting.id; displayName = $Setting.displayName; templateId = $Setting.templateId; values = $values }
}
