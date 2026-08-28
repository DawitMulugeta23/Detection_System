#!/usr/bin/env python3
"""
Log state tracking module for stateful log reading.
Tracks offsets and timestamps per log source.
"""

import json
import os
import datetime
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config

STATE_FILE = config.LOG_STATE_FILE


def load_state():
    """Load log state from disk."""
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return {}
    return {}


def save_state(state):
    """Save log state to disk."""
    try:
        with open(STATE_FILE, 'w') as f:
            json.dump(state, f, indent=2)
    except Exception as e:
        print(f"Error saving log state: {e}")


def update_state(source, offset, timestamp=None):
    """Update state for a specific log source."""
    state = load_state()
    if timestamp is None:
        timestamp = datetime.datetime.now().isoformat()
    
    state[source] = {
        'offset': offset,
        'last_timestamp': timestamp,
        'last_updated': datetime.datetime.now().isoformat()
    }
    save_state(state)


def get_state(source):
    """Get state for a specific log source."""
    state = load_state()
    return state.get(source, {'offset': 0, 'last_timestamp': None})


def clear_state():
    """Clear all log state."""
    if os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)


def get_all_sources():
    """Get all tracked log sources."""
    state = load_state()
    return list(state.keys())