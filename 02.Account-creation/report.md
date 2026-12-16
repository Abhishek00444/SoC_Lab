# Incident Report 02: Unauthorised Local Account Creation and Privilege Escalation



|Field|Detail|
|-|-|
|**Incident ID**|LAB-002|
|**Detected**|2026-12-08 15:23:35|
|**Environment**|Lab (AWS), simulated attacker behaviour on a system I own|
|**Affected host**|Windows victim (`172.31.15.215`)|
|**Account created**|NewLocalUser,T1136.001\_Admin,T1136.001\_PowerShell,T1136.001\_CMD|
|**Created by**|clientuser|
|**Data sources**|index=main Windows Security events 4720 and 4732;|
|**MITRE ATT\&CK**|T1136.001 Create Account: Local Account (T1136)|
|**Kill Chain phase**|Installation (persistence)|
|**Verdict**|True positive (simulated)|
|**Severity**|High in a real environment, because a new privileged account gives an attacker persistent access|

## 1\. Summary

At 2026-12-08 15:23:35, Windows recorded the creation of a new local user account, T1136.001\_CMD, followed immediately by that account being added to the local Administrators group. The activity was performed by clientuser. A new account that is immediately made an administrator is a common persistence technique, because it lets an attacker return even if the original access is removed. This was a controlled simulation I ran in my own lab.

## 2\. Detection

&#x20;Two Windows Security events are central to this scenario:

&#x20; 

&#x20;- 4720: a user account was created.

&#x20;- 4732: a member was added to a security-enabled local group (here, Administrators).

&#x20; 

&#x20;The first search lists both events (also saved in query.spl):

&#x20; 

```spl

&#x20;index=main (EventID=4720 OR EventID=4732)

&#x20;| table \_time,Caller\_User\_Name,EventID,user,result

```

&#x20;**Result**: check result.jpg

## 3\. Investigation timeline



|Time|Observation|
|-|-|
|2026-12-08 15:23:35|Event 4720: account T1136.001\_CMD created by clientuser|
|2026-12-08 15:23:35|Event 4732: T1136.001\_CMD added to the Administrators group|
|NA|No 4624 event observed for this user so the malicious actor didn't access the account after that|



**Key fields checked:**

* **Subject (who did it):** clientuser
* **Target account:** NewLocalUser,T1136.001\_Admin,T1136.001\_PowerShell,T1136.001\_CMD
* **Group:** Administrators
* **Host:** `172.31.15.215`

## 4\. Did the new account get used?

A new account is only a persistence risk if someone logs in with it. I checked for successful logons by the new account:

&#x20; 

```spl

&#x20;index=wineventlog EventCode=4624 Account\_Name="<NEW\_ACCOUNT>"

&#x20;| table \_time, host, Logon\_Type

```

&#x20;**Result**: No logon to these accounts were observed]

## 5\. Verdict

**True positive.** An account was created and immediately granted administrator rights, which matches T1136.001. It was intentional, since I generated it in the lab. In a real environment, this combination outside an approved change would be treated as a likely compromise and escalated.

## 6\. Recommended actions (what I would do in a real SOC)

1. Check whether the creation matches an approved change or ticket. If not, treat it as an incident.
2. Disable the new account and remove it from the Administrators group, then delete it once evidence is preserved.
3. Identify who created it, and review that account's recent activity (logons, processes, other new accounts, scheduled tasks) for the initial access.
4. Reset the credentials of the creating account if it appears compromised, and check other hosts for similar activity.
5. Create an alert for events 4720 and 4732 in quick succession, and for any addition to privileged groups outside change windows.
6. Reduce standing administrator rights, and use least privilege and just-in-time access where possible.
7. Escalate to Level 2 with this report if the activity is unexplained or the new account has been used to log in.

## 7\. False positive considerations

Legitimate administrators and provisioning tools create accounts and add them to groups regularly (new service accounts, helpdesk work, onboarding scripts). To separate them from malicious activity I check: whether there's a matching change ticket, who performed the action, the time of day, how the account was created (command line versus a management tool), and whether the account is used unusually afterwards.

## 8\. Lessons learned

A subsequent presence of 4720 and 4732 event codes can be a malicious action and there should be alerts regarding it.

