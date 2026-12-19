# Windows Failed Login Monitoring Script

$LogPath = "C:\Windows-Security-Monitoring-Lab\FailedLogons.csv"

Write-Host "Collecting failed login events..." -ForegroundColor Cyan

$Events = Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625
} -MaxEvents 20 -ErrorAction SilentlyContinue

if ($Events) {
    $Events |
        Select-Object TimeCreated, Id, MachineName, Message |
        Export-Csv -Path $LogPath -NoTypeInformation

    Write-Host "Found $($Events.Count) failed login events." -ForegroundColor Green
    Write-Host "Results saved to $LogPath"
}
else {
    Write-Host "No failed login events found." -ForegroundColor Yellow
}
