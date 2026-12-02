import pandas as pd
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.model_selection import LeaveOneGroupOut

df = pd.read_csv("data/dataset.csv")
features = ["port_ratio", "answered", "rst_ratio"]
X, y, g = df[features], df["label"], df["file"]

print("Leave-one-file-out results:")
for tr, te in LeaveOneGroupOut().split(X, y, g):
    model = DecisionTreeClassifier(max_depth=3, random_state=0)
    model.fit(X.iloc[tr], y.iloc[tr])
    pred = model.predict(X.iloc[te])
    correct = int((pred == y.iloc[te].values).sum())
    print(f"  {g.iloc[te[0]]:18} true={y.iloc[te[0]]} correct={correct}/{len(te)}")

final = DecisionTreeClassifier(max_depth=3, random_state=0).fit(X, y)
print("\nLearned rules (trained on all data):")
print(export_text(final, feature_names=features))
