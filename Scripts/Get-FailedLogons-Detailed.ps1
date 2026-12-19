# Detailed Windows Failed Login Monitoring Script

$LogPath = "C:\Windows-Security-Monitoring-Lab\FailedLogons-Detailed.csv"

Write-Host "Collecting and analyzing failed login events..." -ForegroundColor Cyan

$Events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625
} -MaxEvents 100 -ErrorAction SilentlyContinue)

$Results = @(
    foreach ($Event in $Events) {

        $XML = [xml]$Event.ToXml()
        $Data = @{}

        foreach ($Item in $XML.Event.EventData.Data) {
            $Data[$Item.Name] = $Item.'#text'
        }

        $Reason = switch ($Data.SubStatus) {
            '0xc000006a' { 'Incorrect password' }
            '0xc0000064' { 'Unknown username' }
            default { $Data.FailureReason }
        }

        [PSCustomObject]@{
            Timestamp = $Event.TimeCreated
            Username = $Data.TargetUserName
            Domain = $Data.TargetDomainName
            LogonType = $Data.LogonType
            FailureReason = $Reason
            Status = $Data.Status
            SubStatus = $Data.SubStatus
            SourceIP = $Data.IpAddress
            Workstation = $Data.WorkstationName
        }
    }
)

if ($Results.Count -gt 0) {
    $Results | Export-Csv -Path $LogPath -NoTypeInformation

    Write-Host "Found $($Results.Count) failed login events." -ForegroundColor Green
    Write-Host "Detailed report saved to $LogPath"
}
else {
    Write-Host "No failed login events found." -ForegroundColor Yellow
}