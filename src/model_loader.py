import pickle
import os

def load_model():
    base = os.path.dirname(os.path.dirname(__file__))

    model = pickle.load(open(os.path.join(base, "model", "model.pkl"), "rb"))
    vectorizer = pickle.load(open(os.path.join(base, "model", "vectorizer.pkl"), "rb"))

    return model, vectorizer