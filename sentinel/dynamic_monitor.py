import time, psutil
def run_dynamic_behavior_check(limit=30):
    # Read-only inventory; this is not a malware sandbox.
    flagged=[]; connections=[]
    for p in psutil.process_iter(["pid","name","cpu_percent","memory_percent"]):
        try:
            info=p.info; name=(info.get("name") or "").lower()
            if any(x in name for x in ("nc.exe","ncat","mimikatz","metasploit")): flagged.append(info)
        except (psutil.NoSuchProcess,psutil.AccessDenied): pass
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status==psutil.CONN_ESTABLISHED and c.raddr:
                connections.append({"pid":c.pid,"remote":f"{c.raddr.ip}:{c.raddr.port}","status":c.status})
    except (psutil.AccessDenied,PermissionError): pass
    return {"timestamp":time.strftime("%Y-%m-%d %H:%M:%S"),"total_processes":len(psutil.pids()),"flagged_processes":flagged[:limit],"connections":connections[:limit]}
