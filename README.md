# Splunk SOC Detection Lab (AWS)

A home SOC lab built on AWS EC2 to practise the core L1 analyst workflow: collect logs into a SIEM, simulate attacks, detect them, map each detection to MITRE ATT\&CK and the Cyber Kill Chain, and document the investigation like a SOC ticket.

> This is a controlled lab. All attacks were run against systems I own, inside my own AWS environment.

\---

## Architecture

```
  +----------------+        TCP 9997         +------------------+
  |  Windows       |  -------------------->  |  Splunk Server   |
  |  victim        |   Universal Forwarder   |  (Splunk         |
  |  (Sysmon +     |                         |   Enterprise)    |
  |   Security log)|                         +------------------+
  +----------------+                                  ^
         ^                                            |
         | attack traffic                     Search / alerts /
         |                                     dashboards (me)
  +----------------+
  |  Attacker      |
  |  instance      |
  +----------------+
```



|Component|Role|Notes|
|-|-|-|
|Splunk server|Receives, indexes and searches logs|Splunk Enterprise on an EC2 instance, receiving on port 9997|
|Windows victim|Generates security logs|Splunk Universal Forwarder, Sysmon \[FILL IN: remove if not used]|
|Attacker|Generates attack traffic|\[FILL IN: e.g. second Windows EC2 instance]|

All instances sit in one VPC and subnet. Security groups restrict management access (RDP, Splunk web) to my own IP and allow only the forwarder and attack traffic needed between lab instances.

## Log sources

|Index|Source|Used for|
|-|-|-|
|`wineventlog`|Windows Security, System, Application, PowerShell|Logons, account changes, script activity|
|`sysmon`|Sysmon Operational|Process creation and host telemetry|

\[FILL IN: remove any row you did not set up.]

## Scenarios

Each scenario has its own folder with an incident report, the Splunk query, and screenshots.

|#|Scenario|MITRE ATT\&CK|Kill Chain phase|Status|
|-|-|-|-|-|
|1|[Brute-force logons](01-brute-force/report.md)|[T1110](https://attack.mitre.org/techniques/T1110/)|Delivery / Exploitation|Done|
|2|Encoded PowerShell|[T1059.001](https://attack.mitre.org/techniques/T1059/001/)|Installation / Actions on Objectives|Planned|
|3|New local admin account|[T1136](https://attack.mitre.org/techniques/T1136/)|Installation|Planned|
|4|Scheduled task persistence|[T1053.005](https://attack.mitre.org/techniques/T1053/005/)|Installation / Persistence|Planned|

This table is updated as each scenario is completed.

## Repo layout

```
splunk-soc-lab/
├── README.md              
├── 01-brute-force/
│   ├── report.md          # incident report
│   ├── query.spl          # Splunk detection query
│   └── images/            # screenshots used in the report
└── 02-.../                # added as each scenario is completed
```

## What I learned

* How to get Windows logs into Splunk with a Universal Forwarder, and why creating the index first matters.
* How to document an alert the way a SOC ticket would: evidence, verdict, recommendation.
* How mapping detections to MITRE ATT\&CK and the Kill Chain makes alerts easier to explain and prioritise.
* How to troubleshoot Universal Forwarder using the CLI commands.
* Various Logon Types used by Windows and what is the difference.
* Hands on training with SPL scripts and how to adjust them to get the most presentable results

## 

## About me

Network security engineer with 1+ year of enterprise security support experience, CCNA and Symantec Edge SWG certified, moving into security operations. https://www.linkedin.com/in/abhishek-k-4a7a63381

