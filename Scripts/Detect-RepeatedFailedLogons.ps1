# Repeated Failed Login Detection Script

$LogPath = "C:\Windows-Security-Monitoring-Lab\RepeatedFailedLogons.csv"
$Threshold = 3

Write-Host "Analyzing failed login activity..." -ForegroundColor Cyan

$Events = @(Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625
} -MaxEvents 100 -ErrorAction SilentlyContinue)

$FailedLogons = foreach ($Event in $Events) {
    $XML = [xml]$Event.ToXml()
    $Data = @{}

    foreach ($Item in $XML.Event.EventData.Data) {
        $Data[$Item.Name] = $Item.'#text'
    }

    [PSCustomObject]@{
        Username = $Data.TargetUserName
        SourceIP = $Data.IpAddress
        Timestamp = $Event.TimeCreated
    }
}

$SuspiciousActivity = @(
    $FailedLogons |
    Group-Object Username, SourceIP |
    Where-Object { $_.Count -ge $Threshold } |
    ForEach-Object {
        [PSCustomObject]@{
            Username = $_.Group[0].Username
            SourceIP = $_.Group[0].SourceIP
            FailedAttempts = $_.Count
            Alert = "Repeated failed logins"
        }
    }
)

if ($SuspiciousActivity.Count -gt 0) {
    $SuspiciousActivity | Export-Csv -Path $LogPath -NoTypeInformation
    Write-Host "WARNING: Repeated failed login activity detected!" -ForegroundColor Red
    $SuspiciousActivity | Format-Table -AutoSize
}
else {
    [PSCustomObject]@{
        Username = "N/A"
        SourceIP = "N/A"
        FailedAttempts = 0
        Alert = "No repeated failed logins detected"
    } | Export-Csv -Path $LogPath -NoTypeInformation

    Write-Host "No repeated failed login activity detected." -ForegroundColor Green
}

Write-Host "Report saved to $LogPath"