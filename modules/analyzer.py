#!/usr/bin/env python3
# =============================================================================
# MODULE: analyzer.py - Threat Detection Logic
# =============================================================================
# This module parses SSH authentication logs and detects brute-force attacks.
# It uses regex patterns to extract IP addresses and counts failed attempts.
# =============================================================================

import re
import pandas as pd
from collections import Counter
from typing import Optional, Dict, List, Tuple

# Import configuration settings
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config


def parse_failed_attempts(raw_logs: str) -> Dict[str, int]:
    """
    Parse raw log data and count failed SSH attempts per IP address.
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        dict: Dictionary mapping IP addresses to failed attempt counts
        
    Example:
        >>> logs = "Failed password for admin from 192.168.1.100 port 22"
        >>> parse_failed_attempts(logs)
        {'192.168.1.100': 1}
    """
    # Initialize counter for failed attempts
    failed_ips = Counter()
    
    # Split logs into individual lines
    lines = raw_logs.split('\n')
    
    # Robust regex pattern to extract IP addresses from log entries
    # Looks for "from IP" in failed attempt contexts
    ip_pattern = re.compile(r'from (\d+\.\d+\.\d+\.\d+)')
    
    # Patterns that indicate a failed authentication attempt
    failure_patterns = [
        "Failed password",
        "Invalid user",
        "authentication failure",
        "Failed publickey",
        "Bad password attempt"
    ]
    
    # Process each line
    for line in lines:
        # Check if this line contains any failure pattern
        is_failure = any(pattern in line for pattern in failure_patterns)
        
        if is_failure:
            # Extract IP address using regex
            match = ip_pattern.search(line)
            if match:
                ip = match.group(1)
                failed_ips[ip] += 1
    
    return dict(failed_ips)


def filter_attackers(failed_ips: Dict[str, int], threshold: int = None) -> Dict[str, int]:
    """
    Filter IPs that exceed the failed attempt threshold.
    
    Args:
        failed_ips (dict): Dictionary of IPs and their failed attempt counts
        threshold (int, optional): Minimum attempts to be flagged as attacker.
                                   Defaults to config.FAILED_ATTEMPT_THRESHOLD.
    
    Returns:
        dict: Dictionary of IPs that exceed the threshold
        
    Example:
        >>> ips = {'192.168.1.100': 5, '10.0.0.1': 2}
        >>> filter_attackers(ips, 3)
        {'192.168.1.100': 5}
    """
    if threshold is None:
        threshold = config.FAILED_ATTEMPT_THRESHOLD
    
    attackers = {
        ip: count 
        for ip, count in failed_ips.items() 
        if count >= threshold
    }
    
    return attackers


def create_attacker_dataframe(attackers: Dict[str, int]) -> Optional[pd.DataFrame]:
    """
    Create a Pandas DataFrame from attacker data.
    
    Args:
        attackers (dict): Dictionary of IPs and their failed attempt counts
        
    Returns:
        pd.DataFrame: DataFrame with columns 'Source IP' and 'Failed Attempts'
                     Returns None if no attackers found
        
    Example:
        >>> attackers = {'192.168.1.100': 5, '10.0.0.1': 7}
        >>> create_attacker_dataframe(attackers)
           Source IP  Failed Attempts
        0  192.168.1.100               5
        1    10.0.0.1               7
    """
    if not attackers:
        return None
    
    # Create DataFrame from dictionary
    df = pd.DataFrame(
        attackers.items(),
        columns=['Source IP', 'Failed Attempts']
    )
    
    # Sort by failed attempts (descending)
    df = df.sort_values(by='Failed Attempts', ascending=False)
    
    # Reset index for clean display
    df = df.reset_index(drop=True)
    
    return df


def analyze_logs(raw_logs: str) -> Optional[pd.DataFrame]:
    """
    Main function to analyze logs and return attackers DataFrame.
    
    This function orchestrates the entire analysis pipeline:
        1. Parse raw logs to count failed attempts per IP
        2. Filter IPs that exceed the threshold
        3. Create and return DataFrame
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        pd.DataFrame: DataFrame with attackers and their attempt counts
                     Returns None if no attackers found
        
    Example:
        >>> raw_logs = "Failed password for admin from 192.168.1.100"
        >>> df = analyze_logs(raw_logs)
        >>> print(df)
           Source IP  Failed Attempts
        0  192.168.1.100               1
    """
    try:
        # Step 1: Parse logs and count failed attempts
        failed_ips = parse_failed_attempts(raw_logs)
        
        # Step 2: Filter attackers based on threshold
        attackers = filter_attackers(failed_ips)
        
        # Step 3: Create and return DataFrame
        return create_attacker_dataframe(attackers)
    
    except Exception as e:
        # Log the error for debugging
        print(f"Error analyzing logs: {e}")
        return None


def extract_all_ips(raw_logs: str) -> List[str]:
    """
    Extract all unique IP addresses from log data.
    
    Useful for generating statistics or additional analysis.
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        list: List of unique IP addresses found in the logs
    """
    ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    ips = set(ip_pattern.findall(raw_logs))
    return list(ips)


def get_attack_summary(raw_logs: str) -> Dict[str, any]:
    """
    Generate a comprehensive summary of attack statistics.
    
    Args:
        raw_logs (str): Raw log data as a multi-line string
        
    Returns:
        dict: Dictionary containing summary statistics
    """
    failed_ips = parse_failed_attempts(raw_logs)
    total_attempts = sum(failed_ips.values())
    unique_attackers = len(failed_ips)
    attackers = filter_attackers(failed_ips)
    
    summary = {
        'total_failed_attempts': total_attempts,
        'unique_ips': unique_attackers,
        'active_attackers': len(attackers),
        'top_attacker': max(attackers.items(), key=lambda x: x[1]) if attackers else None,
        'attack_threshold': config.FAILED_ATTEMPT_THRESHOLD
    }
    
    return summary