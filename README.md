# AI SOC Analyst

An AI assistant that triages security alerts the way a Tier 1 SOC analyst would. It pulls failed-logon alerts from Splunk, decides severity and MITRE ATT&CK technique with rules, uses a local LLM to explain what happened, and sends a color-coded alert to my phone through Discord.

Everything runs locally on my laptop (Llama 3.2 3B via Ollama), so no log data leaves the machine.

## How it works

```
Splunk (homelab domain controller logs)
   ↓  REST API search for failed logons (Event 4625)
Python rules (triage.py)
   ↓  decide severity, MITRE technique, key check, which actions apply
Local LLM (Llama 3.2 3B via Ollama)
   ↓  explains what happened and writes the recommended actions
Discord
      color-coded alert on my phone: 🔴 High, 🟠 Medium, 🟢 Low
```

## Design: code decides, AI explains

Testing on real logs showed the LLM is good at explaining but unreliable at following strict rules. It invented MITRE IDs, overrated severity and recommended unsafe actions. So the work is split:

| Job | Done by | Why |
|---|---|---|
| Severity, MITRE technique, key check, local vs remote actions | **Python rules** | Must be correct and consistent every time |
| Plain-English explanation and recommended steps | **LLM** | Language is what it is good at |
| Disabling accounts, isolating a domain controller | **A human** | Risky actions always need approval |

## Run it

Requirements: Python 3, [Ollama](https://ollama.com) with the `llama3.2:3b` model, and the custom model built from the Modelfile:

```
ollama create soc-analyst -f Modelfile.txt
```

Offline demo with the sample alerts in `alerts.json`:

```
python triage.py
```

Live from Splunk (asks for your Splunk username and password at runtime; nothing is saved):

```
python triage.py --splunk
```

Discord alerts (optional): put your Discord webhook URL in a file called `webhook.txt` in the same folder. This file is in `.gitignore` and must never be committed.

`alerts.json` contains two real alerts from my homelab and one alert labeled **SIMULATED** (an external brute force) to show what a High looks like.

## Files

| File | What it is |
|---|---|
| `triage.py` | The pipeline: Splunk pull, rules, LLM call, Discord alert |
| `alerts.json` | Sample alerts for offline runs |
| `Modelfile.txt` | Current model instructions (v3) |
| `Modelfile-v1.txt`, `Modelfile-v2.txt` | Earlier versions, kept to show how the prompts evolved |

## Limitations

- Only one detection so far: failed logons (Event 4625).
- The homelab data is from August 2026 and comes from a single domain controller.
- The LLM is small (3B parameters) and still writes imperfect explanations. A human should review every report.
- Splunk certificate checks are disabled because the homelab uses a self-signed certificate. Do not do this against production systems.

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

### Day 3 (Dec 11, 2026)
**Did:** Built `triage.py`, a Python pipeline that pulls failed-logon alerts straight from Splunk through its REST API, decides severity, MITRE technique and the key check with rules, asks the local LLM to explain, and posts a color-coded alert to Discord.

**Learned:** Every time the LLM was allowed to make a rule-based decision, it eventually got it wrong. It overruled the code's severity, used T1070 again, and mixed up local and remote advice (suggesting a firewall block for 127.0.0.1). Moving severity, MITRE, the key check and the choice of action rules into code fixed all three alerts. The LLM now only explains, and the reports are consistent.

**Next:** More detections (new admin accounts, group changes, Kerberoasting, log clearing) and a labeled test set to measure accuracy.
