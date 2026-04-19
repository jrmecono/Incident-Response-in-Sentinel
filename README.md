# 🚨 Incident Response in Sentinel

> A collection of hands-on SOC analyst labs focused on building detection rules, triggering real incidents, and working them to closure in Microsoft Sentinel — following the NIST 800-61 Incident Response Lifecycle.

---

## 🧰 Tools & Technologies

![Microsoft Sentinel](https://img.shields.io/badge/Microsoft%20Sentinel-0078D4?style=for-the-badge&logo=microsoft&logoColor=white)
![Defender for Endpoint](https://img.shields.io/badge/Defender%20for%20Endpoint-00A4EF?style=for-the-badge&logo=microsoft&logoColor=white)
![Entra ID](https://img.shields.io/badge/Entra%20ID-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white)
![Azure](https://img.shields.io/badge/Azure-0089D6?style=for-the-badge&logo=microsoftazure&logoColor=white)
![KQL](https://img.shields.io/badge/KQL-FFB900?style=for-the-badge&logo=azuredataexplorer&logoColor=black)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-E22C29?style=for-the-badge&logo=target&logoColor=white)
![NIST 800-61](https://img.shields.io/badge/NIST%20800--61-4CAF50?style=for-the-badge&logo=gov&logoColor=white)

---

## 📂 Scenarios

| # | Scenario | Threat Type | Key Skills | Log Source |
|---|----------|-------------|------------|------------|
| 01 | [PowerShell Suspicious Web Request](./01-PowerShell-Suspicious-Web-Request/README.md) | Post-Exploitation / C2 Download | Process Event Analysis · PowerShell Detection · Incident Response | DeviceProcessEvents |
| 02 | [Impossible Travel Detection](./02-Impossible-Travel-Detection/README.md) | Account Compromise / Identity Threat | Sign-in Log Analysis · Geographic Anomaly Detection · Entra ID | SigninLogs |

---

## 🗂️ Repository Structure

```
Incident-Response-Sentinel/
│
├── README.md                                    ← You are here
│
├── 01-PowerShell-Suspicious-Web-Request/
│   ├── README.md
│   ├── screenshots/
│   └── queries/
│
└── 02-Impossible-Travel-Detection/
    ├── README.md
    ├── screenshots/
    └── queries/
```

---

## 🧠 What These Labs Demonstrate

**Detection Engineering**
Designed and deployed custom Sentinel Scheduled Analytics Rules using KQL — including entity mapping, MITRE ATT&CK categorization, alert grouping, and automated incident creation across multiple log sources (`DeviceProcessEvents`, `SigninLogs`).

**Incident Response**
Worked every incident end-to-end following the **NIST 800-61 Incident Response Lifecycle** — from alert validation and triage, through investigation, containment, eradication, documentation, and formal closure with appropriate classification.

**Identity & Endpoint Threat Detection**
Investigated both endpoint-level threats (PowerShell abuse, script execution) and identity-level threats (impossible travel, account compromise) — covering two of the most critical attack surfaces in a modern enterprise environment.

**MITRE ATT&CK Mapping**
Identified and documented TTPs across all scenarios including T1059.001 (PowerShell), T1105 (Ingress Tool Transfer), and T1078 (Valid Accounts).

---

## 📊 MITRE ATT&CK Coverage

| Technique ID | Technique Name | Scenario |
|---|---|---|
| T1059.001 | PowerShell Execution | 01 — PowerShell Web Request |
| T1105 | Ingress Tool Transfer | 01 — PowerShell Web Request |
| T1078 | Valid Accounts (Account Compromise) | 02 — Impossible Travel |
| T1078.004 | Cloud Accounts | 02 — Impossible Travel |

---

## 💡 Key Takeaways

- **Living-off-the-land techniques** like PowerShell abuse are difficult to detect without process-level logging and behavioral analytics — `DeviceProcessEvents` is essential
- **Identity threats** are often invisible without sign-in log analysis — geographic anomaly detection is a lightweight, high-value detection for account compromise
- **Not every alert is a true positive** — analyst judgment, KQL pivoting, and contextual investigation are what separate noise from real incidents
- **Containment speed matters** — isolating devices and disabling accounts quickly limits blast radius in both endpoint and identity compromise scenarios

---

*Built as part of a hands-on SOC analyst training series focused on real-world detection engineering and incident response workflows in Microsoft Sentinel.*
