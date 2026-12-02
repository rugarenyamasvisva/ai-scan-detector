import numpy as np
import pandas as pd
import joblib
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import LeaveOneGroupOut

df = pd.read_csv("data/dataset.csv")
X, y, g = df[["port_ratio"]], df["label"].values, df["file"]

pred = np.zeros(len(df), dtype=int)
for tr, te in LeaveOneGroupOut().split(X, y, g):
    m = DecisionTreeClassifier(max_depth=1, random_state=0)
    m.fit(X.iloc[tr], y[tr])
    pred[te] = m.predict(X.iloc[te])

wrong = df[pred != y]
print("Held-out mistakes:")
if len(wrong):
    print(wrong[["file", "syns", "unique_ports", "port_ratio", "label"]].to_string(index=False))
else:
    print("none")

print("\nNormal windows: highest port_ratio =", df[df["label"] == 0]["port_ratio"].max())
print("Scan windows:   lowest port_ratio  =", df[df["label"] == 1]["port_ratio"].min())

final = DecisionTreeClassifier(max_depth=1, random_state=0).fit(X, y)
print(f"\nFinal rule: port_ratio > {final.tree_.threshold[0]:.3f} means scan")
joblib.dump(final, "model.joblib")
print("Saved model.joblib")
