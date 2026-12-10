# AI SOC Analyst

An AI assistant that triages security alerts: explains what happened, maps to MITRE ATT&CK, rates severity, and recommends response. Built on an open-source LLM running locally with Ollama.

## Progress Log

### Day 1 (Dec 1, 2026)
**Did:** Ran Llama 3.2 (3B) locally with Ollama and tested it on a brute-force alert (Event ID 4625). Wrote a Modelfile with SOC analyst rules and created a custom model called `soc-analyst`.

**Learned:** The base model sounded confident but was wrong: it rated the alert Medium and misread who the attacker was. With my rules, it correctly identified brute force (MITRE T1110), rated it High, and flagged checking for a successful logon (Event ID 4624). It still made small mistakes, so AI output always needs a human check.

| Before (base model) | After (soc-analyst) |
|---|---|
| ![before](before.png) | ![after](after.png) |

**Next:** Connect Splunk alerts to the model.


### Day 2 (Dec 9, 2026)
**Did:** Pulled real Windows Security logs from my homelab domain controller (AD-DC01) in Splunk. Investigated 126 failed logons (Event 4625) and found they were local (::1 / 127.0.0.1, Logon Types 2 and 7), not a network attack. Tested my AI on this real alert.

**Learned:** On real data, the model failed badly: it made up a MITRE ID (T1070), rated it High, and recommended blocking ::1 and isolating the domain controller. I added a reference sheet (Event IDs, Logon Types, MITRE IDs, severity and safety rules) to the Modelfile. Result: it now correctly identifies local activity, rates it Medium, checks for a 4624 after the failures, and requires human approval for risky actions. It still picks the wrong MITRE ID (T1078 instead of T1110) even when told not to, so rule-based decisions should be done in code, not by the LLM.

| Before (v1) | After (v2.1) |
|---|---|
| ![before](day2-before.png) | ![after](day2-after.png) |

**Next:** Python script that pulls alerts from Splunk, decides severity and MITRE in code, and uses the AI to explain.
