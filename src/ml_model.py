import os
import pandas as pd
import pickle
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neural_network import MLPClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from preprocess import clean_text

def train_model():
    base = os.path.dirname(os.path.dirname(__file__))

    data_path = os.path.join(base, "data", "phishing_legit_dataset_KD_10000.csv")
    model_dir = os.path.join(base, "model")

    df = pd.read_csv(data_path)
    df["text"] = df["text"].apply(clean_text)

    X = df["text"]
    y = df["label"]

    vectorizer = TfidfVectorizer(max_features=3000)
    X_vec = vectorizer.fit_transform(X)

    X_train, X_test, y_train, y_test = train_test_split(
        X_vec, y, test_size=0.2, random_state=42
    )

    model = MLPClassifier(
        hidden_layer_sizes=(128, 64),
        activation='relu',
        max_iter=300,
        random_state=42
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)

    print("Accuracy:", accuracy_score(y_test, y_pred))
    print(classification_report(y_test, y_pred))

    os.makedirs(model_dir, exist_ok=True)

    pickle.dump(model, open(os.path.join(model_dir, "model.pkl"), "wb"))
    pickle.dump(vectorizer, open(os.path.join(model_dir, "vectorizer.pkl"), "wb"))

    print("✅ Model saved successfully!")

if __name__ == "__main__":
    train_model()