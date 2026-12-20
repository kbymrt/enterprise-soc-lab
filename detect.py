"""Offline defensive event correlation for normalized Windows event exports."""
import argparse, json
from collections import defaultdict, deque
from datetime import datetime, timedelta

def detect(events, threshold=5):
    if threshold < 1:
        raise ValueError("threshold must be positive")
    windows = defaultdict(deque)
    alerts = []
    for e in sorted(events, key=lambda e: datetime.fromisoformat(e["time"])):
        t = datetime.fromisoformat(e["time"])
        event_id = int(e["event_id"])
        if event_id == 4625:
            key = (e["host"], e.get("source", "unknown"), e.get("user", "unknown"))
            q = windows[key]
            while q and t-q[0] > timedelta(minutes=5):
                q.popleft()
            q.append(t)
            if len(q) == threshold:
                alerts.append({"rule":"repeated-logon-failure", "severity":"medium", "time":e["time"], "host":e["host"], "user":key[2], "source":key[1], "count":len(q)})
        elif event_id == 4769 and str(e.get("ticket_encryption","")).lower() in {"0x17","23"}:
            alerts.append({"rule":"legacy-kerberos-encryption", "severity":"low", "time":e["time"], "host":e["host"], "user":e.get("user"), "service":e.get("service")})
        elif event_id == 1 and e.get("provider") == "Sysmon" and e.get("image","").replace("\\","/").split("/")[-1].lower() in {"whoami.exe","ipconfig.exe","net.exe"}:
            alerts.append({"rule":"discovery-command", "severity":"informational", "time":e["time"], "host":e["host"], "user":e.get("user"), "image":e["image"]})
    return alerts

def main():
    p=argparse.ArgumentParser()
    p.add_argument("events")
    p.add_argument("--threshold",type=int,default=5)
    a=p.parse_args()
    with open(a.events, encoding="utf-8") as f:
        events=[json.loads(line) for line in f if line.strip()]
    print(json.dumps(detect(events,a.threshold),indent=2))
if __name__=="__main__": main()
