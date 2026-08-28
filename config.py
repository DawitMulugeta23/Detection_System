#!/usr/bin/env python3
# =============================================================================
# CONFIGURATION FILE - Automated SOC Suite
# =============================================================================
# This file contains all configuration settings for the SOC Suite.
# Update these values to match your environment.
# =============================================================================

# ============================
# TARGET SERVER CONFIGURATION
# ============================
# These are the credentials and IP for the Ubuntu Server that runs SSH
# and generates /var/log/auth.log
TARGET_IP = "192.168.180.129"      # IP address of the target Ubuntu Server
TARGET_SSH_USER = "dawitm"          # SSH username on the target server
TARGET_SSH_PASS = "d23cs33m"        # SSH password for the user above

# ============================
# LOG FILE CONFIGURATION
# ============================
# Path to the authentication log file on the target server
LOG_FILE_PATH = "/var/log/auth.log"  # Standard Ubuntu auth log location

# Number of lines to fetch from the log file
# -1 means fetch all lines (use with caution on large logs)
LOG_TAIL_LINES = 500                # Fetch last 50 lines for analysis

# ============================
# DETECTION THRESHOLDS
# ============================
# Number of failed attempts before an IP is flagged as an attacker
FAILED_ATTEMPT_THRESHOLD = 3         # Flag IP after 3 failed attempts

# ============================
# LOCAL FILE CONFIGURATION
# ============================
BLOCKLIST_FILE = "blocked_ip.txt"    # Local file tracking blocked IPs
REPORT_DIR = "reports"               # Directory for incident reports
LOG_DIR = "logs"                     # Directory for SOC event logs

# ============================
# WAZUH INTEGRATION (Optional)
# ============================
# Uncomment if using Wazuh agent for enhanced detection
# WAZUH_ALERT_LOG = "/var/ossec/logs/alerts/alerts.log"
# USE_WAZUH = False  # Set to True to use Wazuh instead of auth.log