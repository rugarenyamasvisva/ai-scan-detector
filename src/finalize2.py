import joblib
import pandas as pd
from sklearn.tree import DecisionTreeClassifier, export_text

FEATURES = ["port_ratio", "answered", "rst_ratio"]
df = pd.read_csv("data/dataset.csv")
final = DecisionTreeClassifier(max_depth=3, random_state=0).fit(df[FEATURES], df["label"])
print(export_text(final, feature_names=FEATURES))
joblib.dump({"model": final, "features": FEATURES}, "model_v2.joblib")
print("Saved model_v2.joblib")
