import os
import urllib.request
import zipfile
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix

# Create project folders
os.makedirs("data", exist_ok=True)
os.makedirs("models", exist_ok=True)

# Download the SMS Spam Collection dataset
url = "https://archive.ics.uci.edu/ml/machine-learning-databases/00228/smsspamcollection.zip"
zip_path = "data/smsspamcollection.zip"

if not os.path.exists("data/SMSSpamCollection"):
    print("Downloading dataset...")
    urllib.request.urlretrieve(url, zip_path)

    with zipfile.ZipFile(zip_path, "r") as zip_ref:
        zip_ref.extractall("data")

# Load dataset
df = pd.read_csv(
    "data/SMSSpamCollection",
    sep="\t",
    header=None,
    names=["label", "message"]
)

df = df.dropna()
df["label"] = df["label"].map({"ham": 0, "spam": 1})
df = df.dropna(subset=["label"])

X = df["message"].astype(str)
y = df["label"].astype(int)

# Split data into training and testing sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Create ML pipeline
model = Pipeline([
    ("tfidf", TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        ngram_range=(1, 2)
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        class_weight="balanced"
    ))
])

# Train model
print("Training SmartShield AI model...")
model.fit(X_train, y_train)

# Evaluate model on unseen test data
predictions = model.predict(X_test)

print("\nMODEL EVALUATION")
print(classification_report(
    y_test,
    predictions,
    target_names=["Legitimate", "Spam"]
))

print("Confusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save trained model
joblib.dump(model, "models/scam_model.joblib")

print("\nModel trained and saved successfully!")