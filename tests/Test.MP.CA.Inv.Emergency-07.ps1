function Test-MpCAInvEmergency07 {
    [MaesterTest(Id='MP.CA.Inv.Emergency-07',Title='Break-glass has a phishing-resistant method',Product='entra',Feature='authentication-methods',Area='privileged-access',ResourceType='User',Severity='High',UserImpact='Low',ImplementationCost='Low',Mitre='None',Control='mcsb-v2:PA-5',Service='Graph',Tag=('Emergency','Wave-Emergency','Rollout'),HelpUrl='https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access',Author='0125joel')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CAInvEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CAInvTest -Skipped -SkipReason 'No emergency accounts configured' -Summary 'Set CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn to assess registered methods.' }
        $map = Read-CAInvConfig -Name 'method-strength-map'
        $methodsMap = Get-CAInvProperty -InputObject $map -Path 'methods' -Default $null
        if (-not $methodsMap) { throw 'Method-strength map unavailable.' }
        $resistant = @()
        $ambiguous = @()
        $methodNames = if ($methodsMap -is [System.Collections.IDictionary]) { @($methodsMap.Keys) } else { @($methodsMap.PSObject.Properties.Name) }
        foreach ($name in $methodNames) {
            $entry = Get-CAInvProperty -InputObject $methodsMap -Path $name -Default $null
            $weight = Get-CAInvProperty -InputObject $entry -Path 'weight' -Default 0
            $mfa = Get-CAInvProperty -InputObject $entry -Path 'mfaStrength' -Default $null
            if ([int]$weight -ne 5) { continue }
            if ($mfa -eq $true) { $resistant += $name }
            elseif ($null -eq $mfa) { $ambiguous += $name }
        }
        if ($resistant.Count -eq 0) { throw 'No unambiguous phishing-resistant MFA methods defined by the catalog.' }
        $evidence = @(foreach ($account in $accounts) {
            $details = @(Read-CAInvGraph -Uri "reports/authenticationMethods/userRegistrationDetails/$($account.id)" -ApiVersion v1.0)
            if ($details.Count -ne 1) { throw "Registration report unavailable for $($account.id)." }
            $methods = @(Get-CAInvProperty -InputObject $details[0] -Path 'methodsRegistered' -Default @())
            $strong = @($methods | Where-Object { $_ -in $resistant } | Sort-Object -Unique)
            $unclear = @($methods | Where-Object { $_ -in $ambiguous })
            [pscustomobject]@{
                User=$account.userPrincipalName; Methods=$methods; Strong=$strong
                MethodSet=($strong -join '|'); Ambiguous=$unclear
                Missing=($strong.Count -eq 0 -and $unclear.Count -eq 0)
            }
        })
        if (@($evidence | Where-Object Missing -eq $true).Count -gt 0) {
            return Complete-CAInvTest -Passed $false -Summary 'A confirmed emergency account has no catalog-mapped phishing-resistant MFA method. TAP is bootstrap only; single-factor certificates do not qualify. Registration reports have latency.' -Evidence $evidence
        }
        $unclearAccounts = @($evidence | Where-Object { $_.Strong.Count -eq 0 })
        $sameMethods = @($evidence | Where-Object { $_.Strong.Count -gt 0 } | Group-Object MethodSet | Where-Object Count -gt 1)
        if ($unclearAccounts.Count -gt 0 -or $sameMethods.Count -gt 0) {
            return Complete-CAInvTest -Investigate -Summary 'Confirm ambiguous certificate MFA configuration and/or resilience where emergency accounts share the same phishing-resistant method set. Compare emergency methods with regular-admin methods manually; report registration has latency and cannot identify key-vendor diversity.' -Evidence $evidence
        }
        Complete-CAInvTest -Passed $true -Summary 'Each configured emergency account has a method with catalog weight 5 and explicit mfaStrength=true; no two share an identical strong-method set. This checks registered capability only, not key custody or regular-admin method diversity.' -Evidence $evidence
    }
    catch { Complete-CAInvTest -Investigate -Summary "Emergency method assessment incomplete: $($_.Exception.Message)" }
}
