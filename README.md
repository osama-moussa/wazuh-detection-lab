# Wazuh Detection Engineering Lab – Encoded PowerShell & RDP Brute Force

Mini SOC / Detection Engineering project using **Wazuh Manager**, Windows + Linux agents, Sysmon, custom detection rules, and a full Incident Response report.

## Project Overview

- Deployed Wazuh Manager v4.9.0
- Enrolled Windows agent (`DESKTOP-NDTJ5HC`) + Linux agent
- Installed and configured Sysmon on Windows
- Simulated multi-stage attack from Kali Linux:
  - RDP Brute Force (Hydra)
  - Encoded PowerShell execution
- Developed custom detection rules (`100010` & `100020`)
- Built dashboard visualizations
- Produced formal Incident Response Report (`IR-2026-0811-01`)

## Repository Structure

```
wazuh-detection-lab/
├── README.md
├── rules/
│   └── custom_rules.xml
├── reports/
│   └── IR-2026-0811-01.md
└── docs/
    └── medium-article.md
```

## Custom Rules

Location: `rules/custom_rules.xml`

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

### Rule Explanation

- **Rule 100010** (Level 10): Detects encoded PowerShell using the classic flags (`-EncodedCommand`, `-enc`, `-e`) via PCRE2 regex. Mapped to MITRE T1059.001.
- **Rule 100020** (Level 12): Correlation rule. Triggers when base rule 60122 fires 5 times from the same source IP within 60 seconds. Mapped to MITRE T1110.001.

## MITRE ATT&CK Mapping

- **T1110.001** – Brute Force: Password Guessing
- **T1059.001** – Command and Scripting Interpreter: PowerShell
- **T1027** – Obfuscated Files or Information

## Incident Report

Full Incident Response & Analysis Report:

- **Document ID:** IR-2026-0811-01
- **Severity:** High (Level 12)
- **Status:** Closed / Mitigated
- **File:** [`reports/IR-2026-0811-01.md`](reports/IR-2026-0811-01.md)

## How to Reproduce

1. Install Wazuh Manager (official single-node guide)
2. Enroll Windows and Linux agents
3. Deploy Sysmon with process creation + full command-line logging
4. Generate attacks:
   - RDP Brute Force using Hydra against port 3389
   - Encoded PowerShell: `powershell -EncodedCommand <Base64>`
5. Copy `rules/custom_rules.xml` content into your local rules file and restart the Wazuh analysis engine
6. Create dashboard visualizations for rules `100010` and `100020`
7. Document findings using the Incident Response format provided

## Lab Components

- Wazuh Manager (Ubuntu)
- Windows Agent + Sysmon
- Linux Agent
- Custom detection rules
- Dashboard + Incident Response Report

## Author

Osama Moussa

---

**Note:** This repository is intended for educational and portfolio purposes. The attacks were simulated in a controlled lab environment.
