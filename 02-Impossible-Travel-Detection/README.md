# ✈️ Impossible Travel Detection — Incident Response Scenario

**Tools Used:** Microsoft Sentinel · Azure Active Directory (Entra ID) · KQL · Log Analytics Workspace · SigninLogs · MITRE ATT&CK Framework  
**Frameworks:** NIST 800-61 Incident Response Lifecycle  
**Skills Demonstrated:** Detection Engineering · Identity Threat Detection · Sign-in Log Analysis · Geographic Anomaly Detection · Account Compromise Investigation

---

## 📋 Overview

Corporations often have policies against working outside designated geographic regions or using non-corporate VPNs. This scenario detects **unusual login patterns** by alerting when a user authenticates from multiple geographic regions within a short time period — a technique known as **Impossible Travel** detection. Not every alert will be a true positive, but each one warrants investigation to rule out account compromise.

This lab walks through building a custom Sentinel detection rule using the `SigninLogs` table, triggering an incident, and working it to closure following the **NIST 800-61 Incident Response Lifecycle**.

---

## 🔧 Pre-Lab Setup

- ✅ Azure Virtual Machine created and running
- ✅ Logs confirmed flowing into Log Analytics Workspace from `SigninLogs`
- ✅ To generate the necessary logs: logged into the VM and then authenticated to `https://portal.azure.com` from within the VM — triggering a sign-in event from an Azure datacenter region (East US 2), creating geographic separation from the local sign-in location

> 📸 **Screenshot:** *Azure portal showing VM running and SigninLogs populated in Log Analytics*

---

## Part 1 — Creating the Detection Rule

### Objective
Build a **Scheduled Analytics Rule** in Microsoft Sentinel that fires when a user logs in from more than a defined number of geographic locations within a 7-day period.

### KQL Detection Query

```kql
let TimePeriodThreshold = timespan(7d);
let NumberOfDifferentLocationsAllowed = 2;
SigninLogs
| where TimeGenerated > ago(TimePeriodThreshold)
| summarize Count = count() by UserPrincipalName, UserId, City = tostring(parse_json(LocationDetails).city), State = tostring(parse_json(LocationDetails).state), Country = tostring(parse_json(LocationDetails).countryOrRegion)
| project UserPrincipalName, UserId, City, State, Country
| summarize PotentialImpossibleTravelInstances = count() by UserPrincipalName, UserId
| where PotentialImpossibleTravelInstances > NumberOfDifferentLocationsAllowed
```

> 📸 **Screenshot:** *KQL query results in Log Analytics showing users with multiple geographic login locations*

---

### Analytics Rule Configuration

Navigated to **Sentinel → Analytics → + Create → Scheduled Query Rule** and configured:

| Setting | Value |
|---|---|
| Rule Status | Enabled |
| MITRE ATT&CK Tactics | Initial Access (T1078) · Credential Access |
| Run Query Every | 4 hours |
| Lookup Data For Last | 7 days (defined in query) |
| Stop Rule After Alert | Yes (24 hours) |
| Alert Grouping | All alerts grouped into 1 incident per 24 hours |
| Incident Creation | Automatic |

**Entity Mappings:**

| Entity Type | Identifier | Value |
|---|---|---|
| Account | AadUserId | UserId |
| Account | DisplayName | UserPrincipalName |

> 📸 **Screenshot:** *Sentinel Analytics rule configuration — General tab*

> 📸 **Screenshot:** *Entity mapping configuration (Account — AadUserId + DisplayName)*

> 📸 **Screenshot:** *Completed rule visible in the Analytics rules list*

---

## Part 2 — Triggering the Alert

The detection rule was triggered by the geographic separation between the local machine sign-in and the Azure portal sign-in from within the VM (East US 2 datacenter region), creating the appearance of logins from multiple locations within the lookback window.

> 📸 **Screenshot:** *Sentinel Incidents panel showing the newly created Impossible Travel incident*

---

## Part 3 — Working the Incident (NIST 800-61 Lifecycle)

---

### 🔵 Phase 1: Preparation

- Roles, responsibilities, and runbooks documented prior to the exercise
- Sentinel and Log Analytics confirmed operational
- Detection rules, entity mappings, and incident automation validated

---

### 🟡 Phase 2: Detection & Analysis

**Step 1 — Validate and Assign**

- Incident confirmed as active in Sentinel → Threat Management → Incidents
- Incident assigned to self; status set to **Active**

> 📸 **Screenshot:** *Incident detail page showing status = Active, assigned owner*

**Step 2 — Investigate**

Launched the investigation graph via **Actions → Investigate** to identify which user accounts triggered the alert.

**Step 3 — Drill Into Each Flagged Account**

For each flagged user, ran the following KQL query to map exact login locations and timestamps:

```kql
let TargetUserPrincipalName = "user@example.com"; // Replace with flagged user
let TimePeriodThreshold = timespan(7d);
SigninLogs
| where TimeGenerated > ago(TimePeriodThreshold)
| where UserPrincipalName == TargetUserPrincipalName
| project TimeGenerated, UserPrincipalName, City = tostring(parse_json(LocationDetails).city), State = tostring(parse_json(LocationDetails).state), Country = tostring(parse_json(LocationDetails).countryOrRegion)
| order by TimeGenerated desc
```

> 📸 **Screenshot:** *KQL results showing login timestamps and geographic locations per user*

**Findings per account:**

| User | Locations | Time Window | Assessment |
|---|---|---|---|
| user1@domain.com | City A → City B | X hours | Suspect — geographically impossible |
| user2@domain.com | City C → City D | X days | Benign — neighboring cities, reasonable travel |

> 📸 **Screenshot:** *Sentinel Investigation graph showing Account entity and login location data*

**Step 4 — Review Additional Activity for Suspect Accounts**

For accounts flagged as suspect, pivoted to `AzureActivity` to review any actions taken during the suspicious login window:

```kql
AzureActivity
| where tostring(parse_json(Claims)["http://schemas.microsoft.com/identity/claims/objectidentifier"]) == "<azure-user-id-guid>"
```

> 📸 **Screenshot:** *AzureActivity results for suspect user showing actions taken during the flagged window*

---

### 🔴 Phase 3: Containment, Eradication & Recovery

**Containment**

For accounts confirmed as true positives:
- User account **disabled in Entra ID (Azure Active Directory)**
- User's manager contacted to notify of potential account compromise
- Active sessions reviewed and revoked

> 📸 **Screenshot:** *Entra ID showing user account disabled*

**Eradication**

- No malware or persistent threat to remove in this scenario
- Further action pending management decision based on investigation findings

**Recovery**

- Accounts determined to be benign positives were left active with no further action
- Compromised accounts to be reinstated after credentials reset and MFA verified

---

### 🟢 Phase 4: Post-Incident Activities

**Lessons Learned**

- **Geo-fencing policies** in Azure can restrict logins to approved regions, reducing impossible travel incidents
- **Conditional Access policies** in Entra ID can block or require MFA for logins from unexpected locations
- Not all impossible travel alerts are malicious — neighboring cities or VPN usage can generate false positives; analyst judgment is essential

All findings, determinations, and recommendations were recorded in the Sentinel incident notes.

> 📸 **Screenshot:** *Sentinel incident notes/comments panel with documented findings and determinations per user*

---

### ⚫ Phase 5: Closure

- All notes and evidence reviewed within the incident
- Each flagged account assessed individually as true or benign positive
- Incident closed in Sentinel as: **Benign Positive / True Positive** (based on findings)

> 📸 **Screenshot:** *Incident closed with appropriate classification in Sentinel*

---

## 🗂️ Summary

| Phase | Action Taken |
|---|---|
| Preparation | Sentinel + SigninLogs environment validated; detection rule built and deployed |
| Detection | Alert fired on users with logins from multiple geographic regions within 7 days |
| Analysis | Each flagged account investigated; login locations and timestamps mapped |
| Containment | Suspect accounts disabled in Entra ID; managers notified |
| Eradication | No active malware; further action pending management decision |
| Recovery | Benign accounts left active; compromised accounts pending credential reset |
| Post-Incident | Geo-fencing and Conditional Access policy recommendations documented |
| Closure | Incident closed as True Positive or Benign Positive based on per-account findings |

---

## 📁 Repository Structure

```
02-Impossible-Travel-Detection/
│
├── README.md                              ← This file
├── screenshots/
│   ├── 01-vm-signinlogs-confirmed.png
│   ├── 02-kql-query-results.png
│   ├── 03-analytics-rule-general.png
│   ├── 04-entity-mapping.png
│   ├── 05-rule-in-analytics-list.png
│   ├── 06-incident-created.png
│   ├── 07-incident-active-assigned.png
│   ├── 08-per-user-location-query.png
│   ├── 09-investigation-graph.png
│   ├── 10-azure-activity-pivot.png
│   ├── 11-entra-account-disabled.png
│   ├── 12-incident-notes.png
│   └── 13-incident-closed.png
└── queries/
    ├── impossible_travel_detection.kql
    ├── per_user_location_analysis.kql
    └── azure_activity_pivot.kql
```

---

*Part of the [Incident-Response-Sentinel](../README.md) repository — a collection of hands-on SOC labs following real-world detection and response workflows.*
