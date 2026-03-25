import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import joblib

def extract_features(url):
    return [
        len(url),
        url.count('.'),
        1 if "https" in url else 0,
        1 if "@" in url else 0,
        url.count('-')
    ]

# Load dataset
data = pd.read_csv("dataset.csv")

# Convert URLs into features
X = data["url"].apply(extract_features).tolist()
y = data["label"]

# Train model
model = RandomForestClassifier(n_estimators=100)
model.fit(X, y)

# Save model
joblib.dump(model, "model.pkl")

print("Model trained successfully!")