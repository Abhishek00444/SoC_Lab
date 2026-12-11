# Incident Report 01: Repeated Failed Logons Against Windows Host



|Field|Detail|
|-|-|
|**Incident ID**|LAB-001|
|**Detected**|2026/12/07 18:45|
|**Environment**|Lab (AWS), simulated attack against a system I own|
|**Affected host**|Windows victim (172.31.15.208)|
|**Source**|`172.31.47.185` (private IP of my attacker instance)|
|**Data source**|`index=main`, OpenSSH operational log|
|**MITRE ATT\&CK**|T1110 Brute Force|
|**Kill Chain phase**|Delivery / Exploitation|
|**Verdict**|True positive (simulated)|
|**Severity**|High, The attacker managed to login|

## 1\. Summary

At 2026/12/09 15:09, my Splunk search showed 9 failed logon events (Windows event 4625) against the Windows victim from a single source, `172.31.47.185`, in a couple of seconds. The attempts targeted clientuser account name. The pattern is consistent with a brute-force or password-guessing attack. The final attempt succeed with a 4624 event code. This was a controlled simulation I ran in my own lab.

## 2\. Detection

The alert logic counts failed logons per source and flags sources above a threshold (also saved in [`query.spl`](query.spl)):

```spl
index=main ("Failed password" OR "Accepted password") source="WinEventLog:OpenSSH/Operational"

&#x20;| rex "(?<outcome>Failed|Accepted) password for (?:invalid user )?(?<user>\\S+) from (?<src\_ip>\\d{1,3}(?:\\.\\d{1,3}){3})"

&#x20;| search user=ClientUser

&#x20;| table \_time, src\_ip, outcome, user


```

**Result:** check result.jpg



## 3\. Investigation timeline

|Time|Observation|
|-|-|
|2026/12/9 15:09:03|First failed logon from `172.31.47.185`|
|2026/12/7 15:09:13|Failure rate increases / many attempts in short window|
|2026/12/7 15:09:18|Last failed logon|
|2026/12/7 15:09:21|Successful logon from the same source|

**Key fields checked in event 4625:**

* **Logon Type:** 3,5 and 8; 8 is the one failing
* **Account targeted:** ClientUser
* **Failure reason / Status codes:** Failed password for clientuser from 172.31.47.185
* **Source network address:** `172.31.47.185`
* `

## 4\. Did the attack succeed?

Failed logons alone show an attempt; a successful logon after repeated failures from the same source suggests compromise. I checked for event 4624 from the same source:

```spl
index=main (EventCode=4625 OR EventCode=4624) LogonType=8 process= "C:\\\\\\\\\\\\\\\\Windows\\\\\\\\\\\\\\\\System32\\\\\\\\\\\\\\\\OpenSSH\\\\\\\\\\\\\\\\sshd.exe
| eval outcome=if(EventCode=4624, "success", "failure")
| stats count BY outcome, Target\\\\\\\_User\\\\\\\_Name
```

**Result:** There were 9 failed login attempts on the username ClientUser followed by one successful login

## 5\. Verdict

**True positive.** The activity matches T1110 and was intentional, since I generated it in the lab. In a real environment I would treat repeated failures from one external source against a single host as suspicious and escalate if any success followed.

## 6\. Recommended actions (what I would do in a real SOC)

1. Block or rate-limit the source IP at the perimeter or security group.
2. Disable the account, force a password reset, and review the session's activity (processes, new accounts, scheduled tasks) for follow-on actions.
3. Enforce an account lockout policy and strong password requirements.
4. Restrict SSH exposure to required sources only, and prefer VPN or a bastion host.
5. Enable multi-factor authentication for remote access.
6. Escalate to Level 2 with this report since there is sign of success.

## 7\. False positive considerations

Failed logons also come from users mistyping passwords, expired service-account credentials, and misconfigured scheduled jobs. To tell them apart I look at: speed of the attempts from a single IP, whether the source is internal and known, and what kind of passwords were actually attempted.



## 8\. Lessons learned

* The windows security event for 4625 and 4624 don't contain the IP address of the user who attempted the OpenSSH login, I had to look into OpenSSH logs and match the timestamp to figure out the attacker IP. A field extract for this will be useful.
* Successful login(4624) on LogonType 3 and 5 doesn't mean a successful login as the password check takes place in LogonType 8
* Brute force is a common and highly used attack, a dashboard and alert for these scenarios will be useful to notice the attack sooner.

