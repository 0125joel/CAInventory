function Get-CAInvLegacyFix {
    <#
    .SYNOPSIS
    The How to fix text of a legacy authentication check that stopped on an error: a wrong setting, or a read that failed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Message, [Parameter(Mandatory)] [string[]] $Permission)
    Write-CAInvTrace 'helper Get-CAInvLegacyFix'
    if ($Message -like 'CAInventory.ImpactLookbackDays must be*') {
        return Get-CAInvSettingFix -Name 'CAInventory.ImpactLookbackDays' -Example '14' -Goal 'set a lookback between 1 and 30 days.'
    }
    if ($Message -like 'CAInventory.LookbackDays must be*') {
        return Get-CAInvSettingFix -Name 'CAInventory.LookbackDays' -Example '90' -Goal 'set a lookback between 1 and 90 days.'
    }
    "$(Get-CAInvReadFix -Permission $Permission)`n`nThe sign-in logs need Microsoft Entra ID P1."
}
