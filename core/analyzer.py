import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
import os

def train_ghost_model():
    # 1. Load the data you just captured
    data_path = "data/training_capture.csv"
    if not os.path.exists(data_path):
        print("[!] CSV not found. Run the sniffer first!")
        return

    df = pd.read_csv(data_path)
    
    # 2. Select features for the AI: RSSI and Sequence Number
    # We use RSSI to see signal 'health'
    features = df[['rssi', 'seq']]

    # 3. Initialize Isolation Forest
    # contamination=0.05 means we expect ~5% of data to be 'attacks'
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    
    print("[*] Training Isolation Forest model...")
    model.fit(features)

    # 4. Save the model to the 'models' folder
    if not os.path.exists('models'):
        os.makedirs('models')
        
    model_path = "models/isolation_forest.pkl"
    joblib.dump(model, model_path)
    print(f"[+] AI Model saved successfully to {model_path}")

if __name__ == "__main__":
    train_ghost_model()