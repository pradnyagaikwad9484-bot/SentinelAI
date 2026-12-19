import streamlit as st, pandas as pd
from sentinel.static_analyzer import run_static_analysis
from sentinel.dynamic_monitor import run_dynamic_behavior_check
from sentinel.siem_analyzer import analyze_siem_logs,SAMPLE
from sentinel.ai_classifier import train_and_predict_threat
st.set_page_config(page_title="SentinelAI",page_icon="🛡️",layout="wide")
st.title("🛡️ SentinelAI")
st.caption("Hybrid Malware Triage · Mini-SIEM · AI Demonstration")
st.warning("Uploaded files are inspected as bytes and never executed. Host monitoring is not a malware sandbox.")
a,b,c,d=st.tabs(["Static + AI","Host Monitor","Mini-SIEM","About"])
with a:
    f=st.file_uploader("Upload file for static inspection")
    if f:
        r=run_static_analysis(f.name,f.getvalue()); m=train_and_predict_threat(r["size_bytes"],r["entropy"],len(r["indicators"]["Suspicious_Commands"]),len(r["indicators"]["URLs"]))
        x,y,z,w=st.columns(4); x.metric("Risk",f'{r["risk_score"]}/100',r["status"]); y.metric("Entropy",r["entropy"]); z.metric("AI demo",m["prediction"],f'{m["probability"]}%'); w.metric("Demo accuracy",f'{m["demo_accuracy"]}%')
        st.json(r["hashes"]); st.json(r["indicators"]); st.write(r["reasons"]); st.caption(m["note"])
with b:
    if st.button("Run read-only host snapshot"):
        q=run_dynamic_behavior_check(); st.write(q["timestamp"],"Processes:",q["total_processes"]); st.dataframe(pd.DataFrame(q["flagged_processes"])); st.dataframe(pd.DataFrame(q["connections"]))
with c:
    f=st.file_uploader("Upload .log or .txt",type=["log","txt"])
    logs=f.getvalue().decode("utf-8","replace") if f else SAMPLE
    logs=st.text_area("Security logs",logs,height=220); threshold=st.number_input("Brute-force threshold",2,100,3)
    if st.button("Analyze SIEM logs"):
        alerts=analyze_siem_logs(logs,int(threshold)); st.metric("Alerts",len(alerts)); st.dataframe(alerts,use_container_width=True)
        if not alerts.empty: st.download_button("Download CSV",alerts.to_csv(index=False).encode(),"sentinelai_alerts.csv","text/csv")
with d:
    st.markdown("Static hashes/entropy/strings; read-only host inventory; SSH/UFW log correlation; Random Forest demo.")
    st.warning("The ML model uses synthetic data. The process monitor is not dynamic malware execution or sandboxing. Heuristics can produce false positives and false negatives.")
