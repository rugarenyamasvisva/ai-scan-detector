import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import LeaveOneGroupOut

df = pd.read_csv("data/dataset.csv")
y, g = df["label"].values, df["file"]
sets = [["port_ratio"], ["syns", "unique_ports", "port_ratio"]]

for features in sets:
    X = df[features]
    for depth in (1, 2, 3, 4):
        pred = np.zeros(len(df), dtype=int)
        for tr, te in LeaveOneGroupOut().split(X, y, g):
            m = DecisionTreeClassifier(max_depth=depth, random_state=0)
            m.fit(X.iloc[tr], y[tr])
            pred[te] = m.predict(X.iloc[te])
        tp = int(((pred == 1) & (y == 1)).sum())
        fn = int(((pred == 0) & (y == 1)).sum())
        fp = int(((pred == 1) & (y == 0)).sum())
        tn = int(((pred == 0) & (y == 0)).sum())
        name = "+".join(features)
        print(f"{name:28} depth={depth} caught={tp} missed={fn} false_alarms={fp} correct_normal={tn}")
