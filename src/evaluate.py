import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.model_selection import LeaveOneGroupOut

df = pd.read_csv("data/dataset.csv")
features = ["syns", "unique_ports", "port_ratio"]
X, y, g = df[features], df["label"], df["file"]

tree = np.zeros(len(df), dtype=int)
for tr, te in LeaveOneGroupOut().split(X, y, g):
    m = DecisionTreeClassifier(max_depth=3, random_state=0)
    m.fit(X.iloc[tr], y.iloc[tr])
    tree[te] = m.predict(X.iloc[te])

def report(name, pred):
    pred = pd.Series(pred, index=df.index)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    print(f"{name:26} caught={tp} missed={fn} false_alarms={fp} correct_normal={tn}")
    bad = df[pred != y].groupby("file").size()
    if len(bad):
        print("   wrong windows by file:", dict(bad))

report("Fixed rule (>15 ports)", (df["unique_ports"] > 15).astype(int))
report("Decision tree (held-out)", tree)

final = DecisionTreeClassifier(max_depth=3, random_state=0).fit(X, y)
print("\nTree trained on everything:")
print(export_text(final, feature_names=features))
