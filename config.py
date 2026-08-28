#!/usr/bin/env python3
# =============================================================================
# CONFIGURATION FILE - Automated SOC Suite
# =============================================================================
# This file contains all configuration settings for the SOC Suite.
# Update these values to match your environment.
# =============================================================================

import os
from dotenv import load_dotenv

# Load environment variables from .env file if it exists
load_dotenv()

# ============================
# TARGET SERVER CONFIGURATION
# ============================
# These are the credentials and IP for the Ubuntu Server
TARGET_IP = os.getenv('TARGET_IP', '192.168.180.129')
TARGET_SSH_USER = os.getenv('TARGET_SSH_USER', 'dawitm')
TARGET_SSH_PASS = os.getenv('TARGET_SSH_PASS', '')  # Now empty by default
SSH_KEY_PATH = os.getenv('SSH_KEY_PATH', '~/.ssh/id_ed25519')
SSH_PORT = int(os.getenv('SSH_PORT', '22'))

# ============================
# WHITELIST CONFIGURATION
# ============================
# IPs that should never be blocked
WHITELIST_IPS = [
    '127.0.0.1',
    '192.168.180.1',      # Controller machine
    '192.168.180.129',    # Target server itself
    '10.0.0.1',           # Add your gateway/router
]

# ============================
# LOG FILE CONFIGURATION
# ============================
LOG_FILE_PATH = "/var/log/auth.log"
LOG_TAIL_LINES = 500

# ============================
# DETECTION THRESHOLDS
# ============================
FAILED_ATTEMPT_THRESHOLD = 3         # Flag IP after 3 failed attempts
ATTACK_WINDOW_SECONDS = 60           # Time window for failed attempts
INACTIVITY_TIMEOUT = 3600            # 1 hour before threat expires (seconds)

# ============================
# DETECTOR CONFIGURATION
# ============================
# SSH brute force detector
SSH_BRUTE_FORCE = {
    'enabled': True,
    'threshold': 3,
    'window_seconds': 60,
    'severity_levels': {
        3: 'MEDIUM',
        5: 'HIGH',
        10: 'CRITICAL'
    }
}

# Login after brute force detector
LOGIN_AFTER_BRUTE = {
    'enabled': True,
    'lookback_seconds': 300,  # Check for successful login within 5 min of failures
    'severity': 'HIGH'
}

# Sudo detector
SUDO_DETECTOR = {
    'enabled': True,
    'failed_threshold': 3,
    'window_seconds': 300,
    'severity': 'HIGH'
}

# User/group change detector
ACCOUNT_CHANGE = {
    'enabled': True,
    'severity': 'HIGH',
    'watch_events': ['user_added', 'user_deleted', 'group_added', 'group_deleted']
}

# Cron detector
CRON_DETECTOR = {
    'enabled': True,
    'severity': 'MEDIUM',
    'suspicious_patterns': [
        r'curl\s+.*\|\s*(sh|bash)',
        r'wget\s+.*\|\s*(sh|bash)',
        r'/tmp/',
        r'/dev/tcp/',
        r'nc\s+-e'
    ]
}

# Integrity detector
INTEGRITY_DETECTOR = {
    'enabled': True,
    'severity': 'HIGH',
    'watch_files': [
        '/etc/passwd',
        '/etc/shadow',
        '/etc/sudoers',
        '/etc/ssh/sshd_config',
        '/etc/group'
    ],
    'hash_algorithm': 'sha256'
}

# Port scan detector
PORT_SCAN_DETECTOR = {
    'enabled': True,
    'threshold': 10,  # Number of connection attempts
    'window_seconds': 60,
    'severity': 'MEDIUM'
}

# New port detector
NEW_PORT_DETECTOR = {
    'enabled': True,
    'severity': 'MEDIUM',
    'allowlist_ports': [22, 80, 443, 3306, 5432]  # Ports that are expected
}

# Package change detector
PACKAGE_CHANGE = {
    'enabled': True,
    'severity': 'MEDIUM',
    'watch_packages': ['openssh-server', 'apache2', 'nginx', 'mysql-server']
}

# ============================
# RESPONSE CONFIGURATION
# ============================
RESPONSE_CONFIG = {
    'auto_block': ['ssh_brute_force', 'port_scan'],  # Auto-respond to these
    'human_review': ['integrity_mismatch', 'sudo_failure', 'account_change', 
                     'cron_change', 'new_port', 'package_change']
}

# ============================
# LOCAL FILE CONFIGURATION
# ============================
BLOCKLIST_FILE = "blocked_ip.txt"
REPORT_DIR = "reports"
LOG_DIR = "logs"
LOG_STATE_FILE = "log_state.json"
THREAT_DB_FILE = "threat_database.csv"
INTEGRITY_HASH_FILE = "integrity_hashes.json"

# ============================
# STREAMLIT CONFIGURATION
# ============================
STREAMLIT_PORT = 8501
STREAMLIT_THEME = "dark"
STREAMLIT_HIDE_MENU = True