# =============================================================================
# MODULE:  modules/threat_store.py (Persistent Threat Database)
# =============================================================================
import pandas as pd
import os
import datetime

THREAT_DB_FILE = "threat_database.csv"

def load_threats():
    """Loads all threats from the CSV file."""
    if os.path.exists(THREAT_DB_FILE):
        try:
            df = pd.read_csv(THREAT_DB_FILE)
            if not df.empty:
                return df
        except:
            pass
    return pd.DataFrame(columns=['Source IP', 'Failed Attempts', 'Timestamp'])

def save_threats(df):
    """Saves threats to the CSV file."""
    df.to_csv(THREAT_DB_FILE, index=False)

def add_threats(new_df):
    """Adds new threats to the database, ignoring duplicates, saving to CSV."""
    existing = load_threats()
    
    if existing.empty:
        combined = new_df.copy()
    else:
        # Combine, drop duplicates based on Source IP, keep the highest Failed Attempts
        combined = pd.concat([existing, new_df]).drop_duplicates(subset=['Source IP'], keep='last')
    
    # Sort by most dangerous
    combined = combined.sort_values(by='Failed Attempts', ascending=False).reset_index(drop=True)
    
    save_threats(combined)
    return combined

def delete_all_threats():
    """Deletes all threats from the database."""
    if os.path.exists(THREAT_DB_FILE):
        os.remove(THREAT_DB_FILE)