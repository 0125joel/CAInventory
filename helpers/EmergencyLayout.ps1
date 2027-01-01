function Get-CAInvEmergencyNoneFix {
    <#
    .SYNOPSIS
    The How to fix text for a check that is Skipped because no emergency accounts are configured.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    Write-CAInvTrace 'helper Get-CAInvEmergencyNoneFix'
    Get-CAInvSettingFix -Name 'CAInventory.EmergencyAccountUpn' -Example '["bg1@contoso.onmicrosoft.com","bg2@contoso.onmicrosoft.com"]' -Goal 'tell the check which accounts are your emergency accounts.'
}

function Get-CAInvEmergencyCatchFix {
    <#
    .SYNOPSIS
    The How to fix text for a check that stopped on an error: a wrong setting, or a read that failed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Message, [Parameter(Mandatory)] [string[]] $Permission)
    Write-CAInvTrace 'helper Get-CAInvEmergencyCatchFix'
    if ($Message -like 'None of the configured emergency accounts exists*') {
        return Format-CAInvFix -Goal 'name accounts that exist in this tenant.' -Steps @(
            'Correct the ids or user principal names in `CAInventory.EmergencyAccountId` or `CAInventory.EmergencyAccountUpn` in `maester-config.json`.'
            'Run the test again.'
        )
    }
    if ($Message -like 'CAInventory.LookbackDays must be*') {
        return Get-CAInvSettingFix -Name 'CAInventory.LookbackDays' -Example '90' -Goal 'set a lookback between 1 and 90 days.'
    }
    Get-CAInvReadFix -Permission $Permission
}

function Get-CAInvEvidenceGapCause {
    <#
    .SYNOPSIS
    Why no policy applied to a sign-in, from its policy results: short texts, one per cause.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [AllowEmptyCollection()] [object[]] $Evaluated)
    Write-CAInvTrace 'helper Get-CAInvEvidenceGapCause'
    $results = @($Evaluated | ForEach-Object { [string](Get-CAInvProperty $_ 'result' '') })
    if ($results.Count -eq 0) { return 'No policy evaluated' }
    if (@($results | Where-Object { $_ -eq 'notEnabled' -or $_ -like 'reportOnly*' }).Count -gt 0) { 'Report-only or off' }
    if ($results -contains 'notAppliedAllAppsExclusion') { 'App excluded' }
    if ($results -contains 'notApplied') { 'Conditions not met' }
}

function Get-CAInvEmergencyMethodStep {
    <#
    .SYNOPSIS
    The fix steps for emergency accounts without a phishing-resistant method, one per cause that was found.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [object[]] $Assessment)
    Write-CAInvTrace 'helper Get-CAInvEmergencyMethodStep'
    $causes = @{ Register = @(); TurnOn = @(); Target = @(); Profile = @(); Key = @(); Certificate = @() }
    foreach ($item in $Assessment) {
        $reasons = @($item.Result.TurnedOff | ForEach-Object { [string]$_.Reason })
        $user = [string]$item.User
        if (@($reasons | Where-Object { $_ -like '*turned off*' }).Count -gt 0) { $causes.TurnOn += $user }
        if (@($reasons | Where-Object { $_ -like '*target groups*' -or $_ -like '*excluded from the method*' }).Count -gt 0) { $causes.Target += $user }
        if (@($reasons | Where-Object { $_ -like '*passkey profiles*' }).Count -gt 0) { $causes.Profile += $user }
        if (@($reasons | Where-Object { $_ -like '*key restrictions*' }).Count -gt 0) { $causes.Key += $user }
        if (@($item.Result.Gaps).Count -gt 0) { $causes.Certificate += $user }
        if ($reasons.Count -eq 0 -and @($item.Result.Gaps).Count -eq 0) { $causes.Register += $user }
    }
    $policies = '**Entra ID** > **Authentication methods** > **Policies**'
    if ($causes.Register) { "Under $policies, check that **Passkey (FIDO2)** is on, includes these accounts and has **Allow self-service set up** on **Yes**. Then sign in as $(Format-CAInvFixName $causes.Register) and register a FIDO2 security key, or set up a certificate if you have a PKI." }
    if ($causes.TurnOn) { "Go to $policies, open the method that the table names for $(Format-CAInvFixName $causes.TurnOn) and turn it on for these accounts." }
    if ($causes.Target) { "Go to $policies, open the method that the table names and include $(Format-CAInvFixName $causes.Target), without an exclusion that holds them." }
    if ($causes.Profile) { "Go to $policies > **Passkey (FIDO2)** and give $(Format-CAInvFixName $causes.Profile) a profile that allows their passkey type." }
    if ($causes.Key) { "Give $(Format-CAInvFixName $causes.Key) a key that is allowed, or change the key restrictions under $policies > **Passkey (FIDO2)**: add the model to an Allow list, or take it off a Block list." }
    if ($causes.Certificate) { "For $(Format-CAInvFixName $causes.Certificate): make the certificate authentication binding multifactor under **Certificate-based authentication**, or register a FIDO2 security key." }
}

function Get-CAInvLogWindowFix {
    <#
    .SYNOPSIS
    The How to fix text for a log window that could not be read: a wrong setting gets its own fix, anything else the fallback.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Message, [Parameter(Mandatory)] [string] $Fallback)
    Write-CAInvTrace 'helper Get-CAInvLogWindowFix'
    if ($Message -like 'CAInventory.LookbackDays must be*') { return Get-CAInvSettingFix -Name 'CAInventory.LookbackDays' -Example '90' -Goal 'set a lookback between 1 and 90 days.' }
    if ($Message -like 'Several workspaces*' -or $Message -like '*configured workspace*') { return Get-CAInvSettingFix -Name 'CAInventory.WorkspaceId' -Example '"<workspace customer ID>"' -Goal 'name the Log Analytics workspace that receives the sign-in logs.' }
    $Fallback
}
