# Windows Threat Detection & Security Monitoring Using Splunk

## Project Overview
A hands-on Security Operations Center (SOC) monitoring project using Splunk Enterprise and Windows Security Event Logs. The project focuses on monitoring authentication activity, investigating failed login attempts, and detecting possible brute-force patterns.

## Tools & Technologies
- Splunk Enterprise
- Windows 11
- Windows Security Event Logs
- Search Processing Language (SPL)

## Project Objectives
- Monitor successful and failed Windows login events.
- Investigate Windows Security Event ID 4625.
- Identify repeated failed authentication attempts.
- Create scheduled security alerts.
- Build a security monitoring dashboard.

## Windows Event IDs Analysed

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4672 | Special privileges assigned to a new logon |
| 4798 | A user's local group membership was enumerated |

## Detection Logic

The project uses SPL to identify three or more failed login events within a five-minute window.

```spl
index=main EventCode=4625 earliest=-5m latest=now
| bin _time span=5m
| stats count by _time ComputerName
| where count >= 3
| eval Threat_Level="High"
| eval Detection="Possible Brute Force Activity"
| table _time ComputerName count Threat_Level Detection
```

## Dashboard

Created a Splunk dashboard named **Windows Security Monitoring**, containing:

1. Login Success vs Failure
2. Failed Login Attempts Over Time
3. Failed Login Investigation
4. Possible Brute Force Detection

## Alert Configuration
- Alert name: Windows Failed Login Detection
- Type: Scheduled
- Severity: High
- Detection threshold: 3 or more failures in a five-minute window
- Schedule: Every five minutes

## Investigation Findings

During the lab investigation:
- Five Event ID 4625 records were identified.
- Four failures occurred within approximately five seconds on November 17, 2026.
- One additional failure was recorded on November 20, 2026.
- The observed source address was 127.0.0.1.
- The pattern was classified as possible repeated local authentication failures, requiring further investigation.

**Note:** This lab finding does not establish a confirmed external brute-force attack.

## Skills Demonstrated
- SIEM monitoring with Splunk
- Windows event log analysis
- SPL search and filtering
- Authentication event investigation
- Security alert configuration
- Basic threat detection
- SOC dashboard development

## Disclaimer
This project was developed in a personal learning lab for educational purposes. Findings are based on locally collected Windows Security Event Logs and should not be interpreted as evidence of a real-world cyberattack.
