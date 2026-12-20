# Triage playbook
1. Validate the alert against the original Windows Security or Sysmon record.
2. Identify the affected identity, endpoint and source address. Compare with normal login patterns.
3. Investigate related successful logons (4624), account changes and process creation.
4. For legacy ticket encryption, establish service configuration and baseline before escalation; RC4 alone does not prove credential theft.
5. Record timestamp, evidence, alternative explanations, scope, confidence and recommended action.
6. Escalate according to the organization's incident response procedure; do not disable accounts solely from these demo alerts.

## Lab validation plan
On an isolated AD test environment, enable Security audit policies and Sysmon process creation collection. Export benign test events and normalize using the documented schema. Compare to the SIEM results (fixed bins differ from sliding windows). Document actual false positives and attach redacted evidence only after testing.
