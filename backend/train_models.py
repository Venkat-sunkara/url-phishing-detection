import pandas as pd
import numpy as np
import os
import joblib
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.tree import DecisionTreeClassifier

def generate_synthetic_data(num_samples=1000):
    """Generates synthetic dataset for training phishing models."""
    np.random.seed(42)
    
    # 0 = Legitimate, 1 = Phishing
    labels = np.random.randint(0, 2, num_samples)
    
    data = []
    for label in labels:
        if label == 1: # Phishing Profile
            data.append({
                'url_length': np.random.randint(50, 150),
                'hostname_length': np.random.randint(15, 50),
                'path_length': np.random.randint(20, 80),
                'count_digits': np.random.randint(5, 30),
                'count_special_chars': np.random.randint(5, 20),
                'count_hyphens': np.random.randint(1, 10),
                'count_dots': np.random.randint(2, 6),
                'https': np.random.choice([0, 1], p=[0.7, 0.3]),
                'contains_ip': np.random.choice([0, 1], p=[0.8, 0.2]),
                'contains_at': np.random.choice([0, 1], p=[0.9, 0.1]),
                'contains_double_slash': np.random.choice([0, 1], p=[0.95, 0.05]),
                'ssl_valid': np.random.choice([0, 1], p=[0.6, 0.4]),
                'ssl_age_days': np.random.randint(0, 90),
                'domain_age_days': np.random.randint(0, 180),
                'is_live': 1,
                'redirects': np.random.randint(0, 4)
            })
        else: # Legitimate Profile
            data.append({
                'url_length': np.random.randint(20, 80),
                'hostname_length': np.random.randint(5, 25),
                'path_length': np.random.randint(5, 40),
                'count_digits': np.random.randint(0, 10),
                'count_special_chars': np.random.randint(0, 8),
                'count_hyphens': np.random.randint(0, 3),
                'count_dots': np.random.randint(1, 3),
                'https': np.random.choice([0, 1], p=[0.05, 0.95]),
                'contains_ip': 0,
                'contains_at': 0,
                'contains_double_slash': 0,
                'ssl_valid': 1,
                'ssl_age_days': np.random.randint(90, 1000),
                'domain_age_days': np.random.randint(180, 3000),
                'is_live': 1,
                'redirects': np.random.randint(0, 2)
            })
            
    df = pd.DataFrame(data)
    return df, labels

if __name__ == "__main__":
    print("Generating synthetic dataset...")
    X, y = generate_synthetic_data(2000)
    
    # Ensure models directory exists
    if not os.path.exists("models"):
        os.makedirs("models")
        
    print("Training Decision Tree...")
    dt = DecisionTreeClassifier(random_state=42)
    dt.fit(X, y)
    joblib.dump(dt, "models/decision_tree.joblib")
    
    print("Training Random Forest...")
    rf = RandomForestClassifier(n_estimators=100, random_state=42)
    rf.fit(X, y)
    joblib.dump(rf, "models/random_forest.joblib")
    
    print("Training Gradient Boosting...")
    gb = GradientBoostingClassifier(n_estimators=100, random_state=42)
    gb.fit(X, y)
    joblib.dump(gb, "models/gradient_boosting.joblib")
    
    print("Models trained and saved in backend/models/ successfully!")
