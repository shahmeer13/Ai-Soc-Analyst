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
