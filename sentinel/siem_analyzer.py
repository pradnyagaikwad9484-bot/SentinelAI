import re
from collections import Counter
import pandas as pd
SAMPLE="""Dec 19 10:12:01 server sshd[1]: Failed password for root from 192.168.1.50 port 54321 ssh2
Dec 19 10:12:03 server sshd[1]: Failed password for root from 192.168.1.50 port 54322 ssh2
Dec 19 10:12:05 server sshd[1]: Failed password for root from 192.168.1.50 port 54323 ssh2
Dec 19 10:15:22 server sshd[2]: Accepted password for ubuntu from 10.0.0.15 port 49152 ssh2
Dec 19 10:18:40 server sudo: ubuntu : COMMAND=/bin/bash
Dec 19 10:20:11 server kernel: [UFW BLOCK] SRC=45.33.32.156 DST=10.0.0.5 PROTO=TCP DPT=22"""
FAIL=re.compile(r"Failed password .*? from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
OK=re.compile(r"Accepted (?:password|publickey) .*? from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")
def analyze_siem_logs(text,threshold=3):
    alerts=[]; failures=[]
    for n,line in enumerate(text.splitlines(),1):
        f=FAIL.search(line); a=OK.search(line)
        if f: failures.append(f.group("ip"))
        elif "[UFW BLOCK]" in line:
            m=re.search(r"\bSRC=(\d{1,3}(?:\.\d{1,3}){3})",line)
            alerts.append({"Severity":"MEDIUM","Event":"Firewall connection blocked","Source_IP":m.group(1) if m else "Unknown","Line":n,"Raw":line})
        elif "sudo:" in line: alerts.append({"Severity":"LOW","Event":"Sudo activity","Source_IP":"Local","Line":n,"Raw":line})
        elif a: alerts.append({"Severity":"INFO","Event":"SSH login success","Source_IP":a.group(1),"Line":n,"Raw":line})
    for ip,count in Counter(failures).items():
        if count>=threshold: alerts.append({"Severity":"HIGH","Event":f"Possible SSH brute-force ({count} failures)","Source_IP":ip,"Line":"-","Raw":f"{count} failures from {ip}"})
    return pd.DataFrame(alerts,columns=["Severity","Event","Source_IP","Line","Raw"])
