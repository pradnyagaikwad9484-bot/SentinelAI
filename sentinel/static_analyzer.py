import hashlib, math, re
from pathlib import Path
def calculate_hashes(b):
    return {"MD5":hashlib.md5(b,usedforsecurity=False).hexdigest(),"SHA1":hashlib.sha1(b,usedforsecurity=False).hexdigest(),"SHA256":hashlib.sha256(b).hexdigest()}
def calculate_entropy(b):
    if not b: return 0.0
    counts=[0]*256
    for x in b: counts[x]+=1
    n=len(b)
    return round(-sum((c/n)*math.log2(c/n) for c in counts if c),3)
def extract_indicators(b):
    pats={"URLs":rb'https?://[^\s"\'<>]+',"IP_Addresses":rb'\b(?:\d{1,3}\.){3}\d{1,3}\b',"Suspicious_Commands":rb'(?:cmd\.exe|powershell|eval\(|exec\(|wget|curl|chmod\s+\+x|registry|base64)'}
    return {k:sorted({x.decode("utf-8","replace") for x in re.findall(p,b,re.I)})[:20] for k,p in pats.items()}
def run_static_analysis(name,b):
    h=calculate_hashes(b); e=calculate_entropy(b); i=extract_indicators(b); score=0; reasons=[]
    if Path(name).suffix.lower() in {".exe",".dll"}:
        score+=10; reasons.append("Executable file signature requires further PE validation.")
    if e>7.2: score+=40; reasons.append("High entropy; possible packing or encryption.")
    if i["Suspicious_Commands"]: score+=35; reasons.append("Suspicious command strings found.")
    if i["URLs"] or i["IP_Addresses"]: score+=20; reasons.append("Network indicators found.")
    score=min(score,100)
    return {"file_name":name,"size_bytes":len(b),"hashes":h,"entropy":e,"indicators":i,"risk_score":score,"status":"HIGH RISK" if score>=60 else "MEDIUM RISK" if score>=30 else "LOW RISK","reasons":reasons or ["No configured indicators matched."]}
