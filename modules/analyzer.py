#!/usr/bin/env python3
# =============================================================================
# MODULE: analyzer.py - Threat Detection Logic
# =============================================================================
# This module parses authentication logs and detects brute-force attacks
# using time-windowed thresholds.
# =============================================================================

import re
import pandas as pd
import datetime
from collections import Counter, defaultdict
from typing import Optional, Dict, List, Tuple, Set
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config


# =============================================================================
# TIME-WINDOWED ANALYSIS
# =============================================================================

def parse_failed_attempts_with_time(raw_logs: str) -> Dict[str, List[datetime.datetime]]:
    """
    Parse raw log data and count failed SSH attempts per IP with timestamps.
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        dict: Dictionary mapping IP addresses to list of attempt timestamps
    """
    # Initialize dictionary for failed attempts
    failed_ips = defaultdict(list)
    
    # Split logs into individual lines
    lines = raw_logs.split('\n')
    
    # Regex patterns
    timestamp_pattern = re.compile(r'^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})')
    ip_pattern = re.compile(r'from (\d+\.\d+\.\d+\.\d+)')
    
    # Patterns that indicate a failed authentication attempt
    failure_patterns = [
        "Failed password",
        "Invalid user",
        "authentication failure",
        "Failed publickey",
        "Bad password attempt"
    ]
    
    current_year = datetime.datetime.now().year
    
    # Process each line
    for line in lines:
        # Check if this line contains any failure pattern
        is_failure = any(pattern in line for pattern in failure_patterns)
        
        if is_failure:
            # Extract IP address
            ip_match = ip_pattern.search(line)
            if ip_match:
                ip = ip_match.group(1)
                
                # Extract timestamp
                ts_match = timestamp_pattern.search(line)
                if ts_match:
                    try:
                        ts_str = ts_match.group(1)
                        ts = datetime.datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S")
                    except:
                        ts = datetime.datetime.now()
                else:
                    ts = datetime.datetime.now()
                
                failed_ips[ip].append(ts)
    
    return dict(failed_ips)


def filter_attackers_time_window(failed_ips: Dict[str, List[datetime.datetime]], 
                                  threshold: int = None, 
                                  window_seconds: int = None) -> Dict[str, int]:
    """
    Filter IPs that exceed the failed attempt threshold within a time window.
    
    Args:
        failed_ips (dict): Dictionary of IPs and their attempt timestamps
        threshold (int, optional): Minimum attempts to be flagged
        window_seconds (int, optional): Time window in seconds
        
    Returns:
        dict: Dictionary of IPs with count of recent failures
    """
    if threshold is None:
        threshold = config.FAILED_ATTEMPT_THRESHOLD
    if window_seconds is None:
        window_seconds = config.ATTACK_WINDOW_SECONDS
    
    now = datetime.datetime.now()
    attackers = {}
    
    for ip, timestamps in failed_ips.items():
        # Count attempts within the time window
        recent_count = sum(1 for ts in timestamps 
                          if (now - ts).total_seconds() <= window_seconds)
        
        if recent_count >= threshold:
            attackers[ip] = recent_count
    
    return attackers


def create_attacker_dataframe(attackers: Dict[str, int], window_seconds: int = None) -> Optional[pd.DataFrame]:
    """
    Create a Pandas DataFrame from attacker data.
    
    Args:
        attackers (dict): Dictionary of IPs and their failed attempt counts
        window_seconds (int, optional): Time window used for analysis
        
    Returns:
        pd.DataFrame: DataFrame with columns 'Source IP', 'Failed Attempts', 'Time Window'
    """
    if not attackers:
        return None
    
    if window_seconds is None:
        window_seconds = config.ATTACK_WINDOW_SECONDS
    
    # Create DataFrame from dictionary
    df = pd.DataFrame(
        [(ip, count, f"{window_seconds}s") for ip, count in attackers.items()],
        columns=['Source IP', 'Failed Attempts', 'Window']
    )
    
    # Sort by failed attempts (descending)
    df = df.sort_values(by='Failed Attempts', ascending=False)
    
    # Reset index for clean display
    df = df.reset_index(drop=True)
    
    return df


def analyze_logs_time_window(raw_logs: str) -> Optional[pd.DataFrame]:
    """
    Main function to analyze logs using time-windowed detection.
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        pd.DataFrame: DataFrame with attackers and their attempt counts
    """
    try:
        # Step 1: Parse logs with timestamps
        failed_ips = parse_failed_attempts_with_time(raw_logs)
        
        # Step 2: Filter attackers based on time-windowed threshold
        attackers = filter_attackers_time_window(failed_ips)
        
        # Step 3: Create and return DataFrame
        return create_attacker_dataframe(attackers)
    
    except Exception as e:
        print(f"Error analyzing logs: {e}")
        return None


# =============================================================================
# LEGACY FUNCTIONS (kept for backward compatibility)
# =============================================================================

def parse_failed_attempts(raw_logs: str) -> Dict[str, int]:
    """
    Legacy function: Parse raw log data and count failed SSH attempts per IP.
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        dict: Dictionary mapping IP addresses to failed attempt counts
    """
    failed_ips = Counter()
    lines = raw_logs.split('\n')
    ip_pattern = re.compile(r'from (\d+\.\d+\.\d+\.\d+)')
    
    failure_patterns = [
        "Failed password",
        "Invalid user",
        "authentication failure",
        "Failed publickey",
        "Bad password attempt"
    ]
    
    for line in lines:
        is_failure = any(pattern in line for pattern in failure_patterns)
        if is_failure:
            match = ip_pattern.search(line)
            if match:
                ip = match.group(1)
                failed_ips[ip] += 1
    
    return dict(failed_ips)


def filter_attackers(failed_ips: Dict[str, int], threshold: int = None) -> Dict[str, int]:
    """
    Legacy function: Filter IPs that exceed the failed attempt threshold.
    
    Args:
        failed_ips (dict): Dictionary of IPs and their failed attempt counts
        threshold (int, optional): Minimum attempts to be flagged
        
    Returns:
        dict: Dictionary of IPs that exceed the threshold
    """
    if threshold is None:
        threshold = config.FAILED_ATTEMPT_THRESHOLD
    
    attackers = {
        ip: count 
        for ip, count in failed_ips.items() 
        if count >= threshold
    }
    
    return attackers


def analyze_logs(raw_logs: str) -> Optional[pd.DataFrame]:
    """
    Legacy function: Main function to analyze logs and return attackers DataFrame.
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        pd.DataFrame: DataFrame with attackers and their attempt counts
    """
    try:
        # Use time-windowed analysis
        return analyze_logs_time_window(raw_logs)
    
    except Exception as e:
        print(f"Error analyzing logs: {e}")
        return None


def extract_all_ips(raw_logs: str) -> List[str]:
    """Extract all unique IP addresses from log data."""
    ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    ips = set(ip_pattern.findall(raw_logs))
    return list(ips)


def get_attack_summary(raw_logs: str) -> Dict[str, any]:
    """Generate a comprehensive summary of attack statistics."""
    failed_ips = parse_failed_attempts_with_time(raw_logs)
    total_attempts = sum(len(timestamps) for timestamps in failed_ips.values())
    unique_attackers = len(failed_ips)
    attackers = filter_attackers_time_window(failed_ips)
    
    # Calculate severity based on attack intensity
    if total_attempts > 100:
        severity = "CRITICAL"
    elif total_attempts > 50:
        severity = "HIGH"
    elif total_attempts > 10:
        severity = "MEDIUM"
    else:
        severity = "LOW"
    
    summary = {
        'total_failed_attempts': total_attempts,
        'unique_ips': unique_attackers,
        'active_attackers': len(attackers),
        'top_attacker': max(attackers.items(), key=lambda x: x[1]) if attackers else None,
        'attack_threshold': config.FAILED_ATTEMPT_THRESHOLD,
        'time_window': config.ATTACK_WINDOW_SECONDS,
        'severity': severity
    }
    
    return summary