function Test-MpCaiEmergency01 {
    [MaesterTest(Id='MP.CAI.Emergency-01',Title='Number of break-glass accounts',Severity='High',Service='Graph',Product='entra')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $accounts = @(Read-CaiEmergencyAccount)
        if ($accounts.Count -eq 0) { return Complete-CaiTest -Investigate -Summary 'Configure CAInventory.EmergencyAccountId or CAInventory.EmergencyAccountUpn; names and permanent-GA membership are not confirmation of emergency-account purpose.' }
        $roles = @(Read-CaiIdentityRole)
        $ga = @($roles | Where-Object { $_.roleTemplate -eq '62e90394-69f5-4237-9190-012177145e10' -or $_.roleName -eq 'Global Administrator' })
        $timeBound = @($ga | Where-Object { $_.assignmentType -eq 'Assigned' -and -not [string]::IsNullOrEmpty([string]$_.endDateTime) })
        $permanentIds = @($ga | Where-Object { $_.assignmentType -eq 'Assigned' -and [string]::IsNullOrEmpty([string]$_.endDateTime) } | ForEach-Object principalId)
        $users = @(Read-CaiIdentityUser)
        $shortlist = @($users | Where-Object {
            $_.onPremisesSyncEnabled -ne $true -and $_.id -in $permanentIds -and $_.id -notin @($accounts.id)
        })
        $expiringCandidates = @($users | Where-Object {
            $_.onPremisesSyncEnabled -ne $true -and $_.id -in @($timeBound.principalId)
        })
        $evidence = [pscustomobject]@{
            ConfirmedAccounts=$accounts; UnconfirmedCloudOnlyPermanentGa=$shortlist
            CloudOnlyExpiringGa=$expiringCandidates; ExpiringAssignments=$timeBound
        }
        $count = @($accounts.id | Select-Object -Unique).Count
        if ($count -lt 2) { return Complete-CaiTest -Passed $false -Summary "Only $count explicitly configured, resolved emergency accounts; at least two are recommended. Additional cloud-only GA accounts in evidence are unconfirmed candidates, never counted as emergency accounts." -Evidence $evidence }
        if ($shortlist.Count -gt 0 -or $expiringCandidates.Count -gt 0) {
            return Complete-CaiTest -Investigate -Summary "$count emergency accounts are confirmed. Confirm whether other cloud-only permanent or expiring Global Administrator accounts are emergency, regular-admin or service accounts. Do not count them without explicit confirmation; any emergency GA assignment must not expire." -Evidence $evidence
        }
        Complete-CaiTest -Passed $true -Summary "$count explicitly configured emergency accounts resolve to live users; this count does not establish their readiness." -Evidence $evidence
    }
    catch { Complete-CaiTest -Investigate -Summary "Emergency-account inventory unavailable: $($_.Exception.Message)" }
}
