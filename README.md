# Enterprise SOC Lab
A small defensive detection and triage system inspired by endpoint-security coursework involving Active Directory, Sysmon, Splunk and Kerberos auditing.

## Architecture
```mermaid
flowchart LR
  W[Windows endpoint] --> C[Windows / Sysmon events]
  D[Domain controller] --> C
  C --> E[Normalized JSONL export]
  E --> R[Correlation engine]
  R --> A[Alerts]
  A --> T[Analyst triage]
```

## Quick start
Python 3.10+, no dependencies:
```sh
python detect.py samples/events.jsonl
python -m unittest -v
```
The synthetic input should produce three alerts: five failed logons within five minutes, a legacy Kerberos encryption observation and a discovery command. These are hypotheses, not proof of compromise.

## Design
Fields: time (ISO 8601 with timezone), host, event_id; optional source, user, service, ticket_encryption, image and provider. The process rule requires provider Sysmon. Failure correlation uses host, source and identity as the key. Windows event IDs are contextual: provider and channel matter.

- [Example Splunk searches](detections/splunk.spl)
- [Incident triage and validation](docs/triage.md)
- [Synthetic sample](samples/events.jsonl)

## Evidence and limitations
The code and sample events are newly reconstructed, AI-assisted portfolio material, not original course submissions. Offline tests prove rule behavior only; live AD, collection and Splunk integration remain to be verified. Fixed-bin Splunk queries are illustrative rather than identical to the Python sliding-window rule. No passwords or actual user events are included.
