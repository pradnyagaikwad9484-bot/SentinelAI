import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
def train_and_predict_threat(size,entropy,commands,urls):
    # Synthetic demonstration only; not validated on real malware.
    rng=np.random.default_rng(42); n=600
    benign=np.column_stack([rng.uniform(10,5000,n//2),rng.uniform(3.5,6.5,n//2),rng.integers(0,2,n//2),rng.integers(0,2,n//2)])
    malicious=np.column_stack([rng.uniform(5,2000,n//2),rng.uniform(6.8,7.99,n//2),rng.integers(1,8,n//2),rng.integers(1,10,n//2)])
    X=np.vstack([benign,malicious]); y=np.array([0]*(n//2)+[1]*(n//2))
    xt,xv,yt,yv=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
    model=RandomForestClassifier(n_estimators=100,random_state=42).fit(xt,yt)
    sample=np.array([[size/1024,entropy,commands,urls]])
    p=int(model.predict(sample)[0]); prob=round(float(model.predict_proba(sample)[0][1])*100,2)
    return {"prediction":"MALICIOUS-LIKE" if p else "BENIGN-LIKE","probability":prob,"demo_accuracy":round(accuracy_score(yv,model.predict(xv))*100,2),"note":"Synthetic demo model; not real-world malware detection accuracy."}
