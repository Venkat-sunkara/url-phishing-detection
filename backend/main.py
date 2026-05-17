from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
from extractor import extract_all_features, calculate_risk_score
import joblib
import pandas as pd
import os

app = FastAPI()

# Allow CORS for the frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Load Models (if they exist)
models = {}
model_dir = "models"
if os.path.exists(model_dir):
    try:
        models['decision_tree'] = joblib.load(os.path.join(model_dir, "decision_tree.joblib"))
        models['random_forest'] = joblib.load(os.path.join(model_dir, "random_forest.joblib"))
        models['gradient_boosting'] = joblib.load(os.path.join(model_dir, "gradient_boosting.joblib"))
        print("ML Models loaded successfully!")
    except Exception as e:
        print(f"Warning: Could not load models. {e}")

class URLRequest(BaseModel):
    url: str

@app.post("/api/analyze")
def analyze_url(request: URLRequest):
    url = request.url
    
    if not url.startswith("http://") and not url.startswith("https://"):
        url_to_parse = "http://" + url
    else:
        url_to_parse = url
        
    features = extract_all_features(url_to_parse)
    risk_assessment = calculate_risk_score(features) # Keep heuristic as baseline
    
    # Run ML Predictions if models are loaded
    ml_predictions = {}
    if len(models) == 3:
        # Convert features dict to DataFrame (1 row) to match training format
        # IMPORTANT: feature names must match EXACTLY what was used in training
        feature_keys = [
            'url_length', 'hostname_length', 'path_length', 'count_digits', 
            'count_special_chars', 'count_hyphens', 'count_dots', 'https', 
            'contains_ip', 'contains_at', 'contains_double_slash', 'ssl_valid', 
            'ssl_age_days', 'domain_age_days', 'is_live', 'redirects'
        ]
        
        row_data = {k: [features.get(k, 0)] for k in feature_keys}
        df = pd.DataFrame(row_data)
        
        try:
            # 1 = Phishing, 0 = Legitimate
            rf_pred = int(models['random_forest'].predict(df)[0])
            gb_pred = int(models['gradient_boosting'].predict(df)[0])
            dt_pred = int(models['decision_tree'].predict(df)[0])
            
            ml_predictions = {
                'random_forest': "Phishing" if rf_pred == 1 else "Legitimate",
                'gradient_boosting': "Phishing" if gb_pred == 1 else "Legitimate",
                'decision_tree': "Phishing" if dt_pred == 1 else "Legitimate",
            }
            
            # Update the main risk level if ML overwhelmingly thinks it's phishing
            votes = rf_pred + gb_pred + dt_pred
            if votes >= 2:
                risk_assessment['level'] = "Phishing (ML Detected)"
                risk_assessment['score'] = max(risk_assessment['score'], 85)
                risk_assessment['reasons'].append("Multiple AI Models flagged this as Phishing")
            elif votes == 0 and risk_assessment['score'] < 50:
                risk_assessment['level'] = "Safe (ML Verified)"
                risk_assessment['score'] = min(risk_assessment['score'], 15)
        except Exception as e:
            print(f"Error during ML prediction: {e}")

    return {
        "url": url,
        "features": features,
        "risk": risk_assessment,
        "ml_predictions": ml_predictions
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
