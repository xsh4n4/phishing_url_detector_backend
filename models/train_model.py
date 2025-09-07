import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
import joblib
import os
import re
from urllib.parse import urlparse

def extract_features(url):
    features = {}
    parsed_url = urlparse(url)
    
    # URL length
    features["url_length"] = len(url)
    
    # Number of dots
    features["n_dots"] = url.count(".")
    
    # Number of hyphens
    features["n_hypens"] = url.count("-")
    
    # Number of slashes
    features["n_slash"] = url.count("/")
    
    # Number of question marks
    features["n_questionmark"] = url.count("?")
    
    # Number of equals signs
    features["n_equal"] = url.count("=")
    
    # Number of at signs
    features["n_at"] = url.count("@")
    
    # Number of ampersands
    features["n_and"] = url.count("&")
    
    # Number of exclamation marks
    features["n_exclamation"] = url.count("!")
    
    # Number of spaces
    features["n_space"] = url.count(" ")
    
    # Number of tilde
    features["n_tilde"] = url.count("~")
    
    # Number of comma
    features["n_comma"] = url.count(",")
    
    # Number of plus
    features["n_plus"] = url.count("+")
    
    # Number of asterisk
    features["n_asterisk"] = url.count("*")
    
    # Number of hastag
    features["n_hastag"] = url.count("#")
    
    # Number of dollar
    features["n_dollar"] = url.count("$")
    
    # Number of percent
    features["n_percent"] = url.count("%")
    
    # Number of redirection (// in path)
    features["n_redirection"] = 1 if "//" in parsed_url.path else 0
    
    # Check for IP address in hostname
    features["ip_address"] = 1 if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", parsed_url.hostname or "") else 0
    
    return features

def train_and_save_model(dataset_path, model_path, vectorizer_path):
    # Load the dataset
    df = pd.read_csv(dataset_path)
    
    # Rename 'phishing' column to 'Label' for consistency
    df = df.rename(columns={"phishing": "Label"})
    
    # Extract URL from the first column (assuming it's the URL column)
    # The dataset provided seems to have features directly, not the URL itself.
    # Let's assume the first column is the URL if it's not explicitly named 'URL'.
    # If the dataset only contains features, we need to adjust.
    
    # Based on the file read, the dataset contains features directly, not the URL string.
    # So, we will use the existing features and the 'phishing' column as the label.
    
    # Separate features (X) and target (y)
    X = df.drop("Label", axis=1) # All columns except 'Label' are features
    y = df["Label"]
    
    # No need for TfidfVectorizer if features are already extracted numerical values
    # If we were to use the URL string directly, we would use TfidfVectorizer.
    
    # Split data into training and testing sets
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # Train a Logistic Regression model
    model = LogisticRegression(max_iter=1000)
    model.fit(X_train, y_train)
    
    # Evaluate the model
    y_pred = model.predict(X_test)
    print(f"Accuracy: {accuracy_score(y_test, y_pred)}")
    print(classification_report(y_test, y_pred))
    
    # Save the trained model
    joblib.dump(model, model_path)
    print(f"Model saved to {model_path}")

if __name__ == '__main__':
    dataset_file = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'data', 'web-page-phishing.csv')
    model_file = os.path.join(os.path.dirname(__file__), 'phishing_model.pkl')
    
    # Create the ml_model directory if it doesn't exist
    os.makedirs(os.path.dirname(model_file), exist_ok=True)

    try:
        train_and_save_model(dataset_file, model_file, None) # No vectorizer needed for this dataset
    except Exception as e:
        print(f"Error during model training: {e}")


