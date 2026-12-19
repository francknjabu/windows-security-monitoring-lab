# Windows Security Monitoring & Incident Investigation Lab

## Project Overview
A hands-on Windows security monitoring project using Windows Server 2025, Active Directory, Windows Security Event Logs, and PowerShell.

The project demonstrates failed authentication monitoring, event analysis, basic suspicious login detection, and incident documentation.

## Environment
- Windows Server 2025
- Active Directory Domain: adlab.local
- Windows Security Event Log
- PowerShell 5.1

## Monitoring and Detection
Monitored Windows Security Event ID 4625 (failed logon).

Developed PowerShell scripts to:
- Collect failed authentication events.
- Extract usernames, timestamps, logon types, status codes, and source addresses.
- Export structured event data to CSV.
- Group failed attempts by username and source IP.
- Flag three or more failed attempts from the same username and source IP.
- Generate reports when no repeated activity is detected.

## Investigation
Performed a controlled failed-login test using an intentionally incorrect password.

Analyzed:
- Event ID 4625
- Status and SubStatus codes
- Logon type
- Source address
- Target account

The test generated one failed authentication event. The source address was the local loopback address (`::1`).

## Project Structure
```text
Windows-Security-Monitoring-Lab/
├── Documentation/
│   ├── Investigation-001-Failed-Logon.txt
│   └── Investigation-Summary.txt
├── Scripts/
│   ├── Get-FailedLogons.ps1
│   ├── Get-FailedLogons-Detailed.ps1
│   └── Detect-RepeatedFailedLogons.ps1
├── FailedLogons.csv
├── FailedLogons-Detailed.csv
└── RepeatedFailedLogons.csv