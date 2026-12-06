function Test-MpCaiAuth14 {
    [MaesterTest(Id='MP.CAI.Auth-14',Title='Individual authentication methods',Severity='Info',Service='Graph',Product='entra',LongRunning=$true,Mitre='None')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $optIn = Get-MtSetting -Name 'CAInventory.IncludeSensitiveMethodDetails' -Default $false
        if ($optIn -isnot [bool]) { throw 'CAInventory.IncludeSensitiveMethodDetails must be a boolean.' }
        if (-not $optIn) { return Complete-CaiTest -Skipped -Summary 'Individual authentication-method reads require explicit opt-in; registration readiness uses the reporting endpoint instead.' }
        $users = @(Read-CaiIdentityUser | Where-Object { $_.userType -eq 'Member' })
        if ($users.Count -eq 0) { return Complete-CaiTest -Skipped -Summary 'No member users were returned for individual method inventory.' }
        $inventory = @(foreach ($user in $users) {
            $id = [string](Get-CaiProperty $user 'id' '')
            if (-not $id) { throw 'A member user has no object ID.' }
            $methods = @(Read-CaiGraph -Uri "users/$([uri]::EscapeDataString($id))/authentication/methods")
            $types = @(foreach ($method in $methods) {
                $type = [string](Get-CaiProperty $method '@odata.type' '')
                if (-not $type) { throw "An authentication method for user '$id' has no type." }
                $type -replace '^#microsoft\.graph\.', '' -replace 'AuthenticationMethod$', ''
            })
            $types = @($types | Sort-Object -Unique)
            [pscustomobject]@{ UserId = $id; UserPrincipalName = $user.userPrincipalName; MethodTypes = $types }
        })
        Complete-CaiTest -Passed $true -Summary "Inventoried method types for $($inventory.Count) member users. Per-user method details are sensitive; phone numbers and other method data are not included." -Evidence $inventory
    }
    catch { Complete-CaiTest -Investigate -Summary "Individual authentication methods could not be completely inventoried: $($_.Exception.Message)" }
}
