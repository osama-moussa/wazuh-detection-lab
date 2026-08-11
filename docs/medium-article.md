# Building a Mini SOC Lab with Wazuh: Custom Detection Engineering for Encoded PowerShell & RDP Brute Force

A complete Detection Engineering project covering Wazuh Manager deployment, Windows + Linux agents, Sysmon, attack simulation, custom rules, dashboard, and a full Incident Response Report.

### Introduction

In this project I built a realistic mini-SOC lab using **Wazuh** as the SIEM/XDR platform. The goal was to go beyond the default ruleset and create custom detection engineering rules for two common real-world techniques:

- Encoded PowerShell execution (MITRE T1059.001)
- RDP Brute Force (MITRE T1110.001)

I installed Wazuh Manager, enrolled Windows and Linux agents, deployed Sysmon, simulated the attacks from a Kali Linux machine, wrote custom rules, created a focused dashboard, and produced a formal Incident Response & Analysis Report.

This article documents the full process, including the actual incident report generated from the lab.

### Lab Architecture

- **Wazuh Manager**: Ubuntu – version 4.9.0
- **Windows Agent**: DESKTOP-NDTJ5HC (192.168.1.5) with Sysmon
- **Linux Agent**: Ubuntu endpoint
- **Attacker**: Kali Linux (192.168.1.X)

### 1. Installing Wazuh Manager

I followed the official single-node installation guide (Manager + Indexer + Dashboard). After installation the manager was ready to accept agents and process events.

### 2. Connecting Windows and Linux Agents

**Linux Agent**  
Installed the agent, configured `ossec.conf` with the manager IP, and verified Active status in the dashboard.

**Windows Agent**  
Installed via MSI, pointed it to the manager IP, and confirmed enrollment and event forwarding.

### 3. Installing Sysmon

I installed Sysmon on the Windows endpoint with a configuration focused on process creation, full command-line arguments, and network connections. This was essential for capturing the encoded PowerShell command line that native Windows logging sometimes truncates.

### 4. Attack Simulation

**Phase 1 – RDP Brute Force**  
Used Hydra from Kali Linux against port 3389 targeting the local Administrator account. Multiple failed logons (Event ID 4625) were generated within a short time window.

**Phase 2 – Encoded PowerShell**  
Executed the following command:

```powershell
powershell -EncodedCommand <Base64_Payload>
```

The decoded payload was a simple test command (`write-host "Test PowerShell"`), but the technique itself is commonly used for defense evasion.

### 5. Custom Detection Rules

The following rules were added to the local ruleset:

```xml
<group name="local,syslog,ssio,">
  <!-- Rule 1: Detection for Encoded PowerShell Execution -->
  <rule id="100010" level="10">
    <if_group>windows</if_group>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(-encodedcommand|-enc\s|-e\s)</field>
    <description>Detection Engineering: Suspicious Encoded PowerShell Execution Detected</description>
    <mitre>
      <id>T1059.001</id>
    </mitre>
  </rule>

  <!-- Rule 2: Custom Brute Force Alert (Multiple Failed Logons) -->
  <rule id="100020" level="12" frequency="5" timeframe="60">
    <if_matched_sid>60122</if_matched_sid>
    <same_source_ip />
    <description>Detection Engineering: High Severity RDP Brute Force Attack Detected from $(win.eventdata.ipAddress)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>
</group>
```

- Rule **100010** detects the classic encoded PowerShell flags using PCRE2.
- Rule **100020** is a correlation rule that escalates multiple failed logons (base rule 60122) from the same source IP into a high-severity Level 12 alert.

### 6. Dashboard

A dedicated dashboard was created showing:

- Alerts from custom rules 100010 and 100020
- Timeline of the attack chain
- Source IP (Kali) and affected asset
- MITRE technique mapping

---

## INCIDENT RESPONSE & ANALYSIS REPORT

**Document ID:** IR-2026-0811-01  
**Severity Level:** High (Level 12)  
**Date & Time:** August 11, 2026 — 15:08:00 to 15:30:00 EEST  
**Analyst:** SOC Analyst  
**Status:** Closed / Mitigated

### 1. Executive Summary

On August 11, 2026, the SOC SIEM environment (Wazuh) detected a multi-stage attack simulation directed against internal assets (DESKTOP-NDTJ5HC and Linux endpoint). The activity involved an initial Reconnaissance and Remote Desktop Protocol (RDP) Brute Force attack launched from Kali Linux, followed by the execution of obfuscated Base64-encoded PowerShell commands on the target host. All events were successfully detected, correlated, and flagged via custom detection engineering rules mapped to the MITRE ATT&CK framework.

### 2. Incident Overview & Affected Assets

- **Affected Endpoint (Victim):** DESKTOP-NDTJ5HC (192.168.1.5)
- **Attacker Infrastructure:** Kali Linux (192.168.1.X)
- **Monitored By:** Wazuh Manager v4.9.0
- **Detection Engine:** Wazuh Ruleset + Custom Rules (100010, 100020)

### 3. Timeline of Events (Chronological Order)

- **15:08:07 – 15:08:24**  
  Multiple RDP failed login attempts using Administrator  
  Event ID 4625 / Rule 60122 | Severity: Level 5 | Source: Kali Linux IP

- **15:08:21**  
  Correlation Rule triggered: Multiple Failed Logons  
  Rule 60204 / Custom 100020 | Severity: Level 12 | Source: Kali Linux IP

- **15:08:26**  
  Target User Account Locked Out by OS Policy  
  Event ID 4740 / Rule 60115 | Severity: Level 9 | Source: Local OS

- **15:27:00**  
  Execution of Base64 Encoded PowerShell Process  
  Event ID 4688 / Custom 100010 | Severity: Level 10 | Source: Local Host

### 4. Technical Analysis & Findings

**Phase 1: RDP Brute Force Attack (Credential Access)**

- Mechanism: The attacker utilized Hydra over port 3389 (RDP) targeting the Administrator account.
- SIEM Correlation: Individual logon failures triggered Rule 60122. Upon reaching the threshold of more than 5 failures within 60 seconds, Custom Rule 100020 fired a Level 12 high-severity alert.
- Mitigation Triggered: Windows Account Lockout Policy automatically engaged (Event ID 4740), stopping further authentication attempts.

**Phase 2: Encoded PowerShell Execution (Execution / Defense Evasion)**

- Mechanism: The attacker executed a PowerShell process with the `-EncodedCommand` flag containing a Base64 payload.
- De-obfuscation: Script Block Logging and Process Creation events revealed the decoded payload: `write-host "Test PowerShell"`.
- SIEM Detection: Custom Rule 100010 matched the regex pattern `(?i)(-encodedcommand|-enc\s|-e\s)` in `win.eventdata.commandLine`, mapping directly to MITRE ATT&CK T1059.001.

### 5. MITRE ATT&CK Mapping

**Tactics:** Defense Evasion, Execution, Credential Access

**Techniques:**
- T1110.001 — Brute Force: Password Guessing
- T1059.001 — Command and Scripting Interpreter: PowerShell
- T1027 — Obfuscated Files or Information

### 6. Recommendations & Remediation Actions

**Network Layer**
- Restrict RDP (Port 3389) via firewall to authorized management subnets / VPN only.
- Enforce Network Level Authentication (NLA) for all RDP sessions.

**Endpoint Defense**
- Constrain PowerShell via Constrained Language Mode (CLM) or AppLocker / WDAC policies.
- Enable PowerShell Script Block Logging (Event ID 4104) on all endpoints.

**Identity & Access Management (IAM)**
- Enforce Multi-Factor Authentication (MFA) for all administrative remote access.
- Disable or rename the default local Administrator account across enterprise images.

**Status:** Incident closed and mitigated. Custom rules performed as designed and successfully detected both stages of the attack chain.

---

### Lessons Learned

- Custom correlation rules (frequency + same_source_ip) turn noisy individual events into high-fidelity incidents.
- Sysmon + full command-line visibility is critical for detecting encoded PowerShell.
- Always validate detections with real attack simulations.
- Documenting the full incident response process strengthens both technical skills and professional reporting capability.

### Conclusion

This lab demonstrates a complete Detection Engineering workflow: from infrastructure deployment and agent enrollment, through attack simulation and custom rule development, to formal incident reporting. The custom rules and the resulting IR-2026-0811-01 report form a solid portfolio piece for anyone pursuing SOC, Detection Engineering, or Threat Hunting roles.
