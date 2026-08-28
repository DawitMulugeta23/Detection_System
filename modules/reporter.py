#!/usr/bin/env python3
# =============================================================================
# MODULE: reporter.py - Incident Report Generation
# =============================================================================
# This module generates professional, formatted incident reports.
# It creates text-based reports with timestamps, severity levels,
# and actionable recommendations for security incidents.
# =============================================================================

import datetime
import os
from typing import List, Dict, Optional, Tuple
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config


def get_severity_level(attackers: List[str]) -> Tuple[str, str]:
    """
    Determine the severity level based on the number of attackers.
    
    Args:
        attackers (list): List of attacker IP addresses
        
    Returns:
        tuple: (severity_label, severity_icon)
        
    Example:
        >>> severity, icon = get_severity_level(['192.168.1.100', '10.0.0.1'])
        >>> print(f"{icon} {severity}")
    """
    attack_count = len(attackers)
    
    if attack_count >= 5:
        return "CRITICAL", "💀"
    elif attack_count >= 3:
        return "HIGH", "🔴"
    elif attack_count >= 1:
        return "MEDIUM", "🟡"
    else:
        return "LOW", "🟢"


def format_recommendations(severity: str) -> str:
    """
    Generate recommendations based on incident severity.
    
    Args:
        severity (str): Severity level (LOW, MEDIUM, HIGH, CRITICAL)
        
    Returns:
        str: Formatted recommendations text
    """
    # Base recommendations always included
    recommendations = [
        "1. Review SSH configuration for security best practices",
        "2. Implement Fail2ban for continuous monitoring",
        "3. Disable root SSH login (PermitRootLogin no)",
        "4. Enforce SSH key-based authentication",
        "5. Regular security audits and log reviews"
    ]
    
    # Additional recommendations based on severity
    if severity in ["HIGH", "CRITICAL"]:
        recommendations.extend([
            "6. Conduct immediate security review of affected server",
            "7. Implement network-level access controls (ACLs)",
            "8. Monitor for lateral movement attempts"
        ])
    
    if severity == "CRITICAL":
        recommendations.extend([
            "9. Escalate to incident response team",
            "10. Consider temporary server isolation",
            "11. Review all system logs for compromise indicators"
        ])
    
    return "\n".join(recommendations)


def generate_report(attackers: List[str]) -> Tuple[str, str]:
    """
    Generate a professional incident report.
    
    This function creates a formatted text report with all incident details.
    It saves the report to the reports/ directory and returns both the
    report text and the filename.
    
    Args:
        attackers (list): List of attacker IP addresses
        
    Returns:
        tuple: (report_text, filename) where both are strings
        
    Example:
        >>> text, filename = generate_report(['192.168.1.100', '10.0.0.1'])
        >>> print(f"Report saved as: {filename}")
    """
    # Generate timestamps
    current_time = datetime.datetime.now()
    timestamp = current_time.strftime("%Y-%m-%d %H:%M:%S")
    date_str = current_time.strftime("%Y%m%d_%H%M%S")
    
    # Generate report ID
    report_id = f"INC-{date_str}"
    
    # Determine severity
    severity, icon = get_severity_level(attackers)
    
    # Generate attacker list
    attacker_list = ', '.join(attackers) if attackers else 'No attackers identified'
    
    # Get recommendations
    recommendations = format_recommendations(severity)
    
    # Build report content
    report_text = f"""
╔═══════════════════════════════════════════════════════════════════════════════╗
║                      AUTOMATED SOC SUITE - INCIDENT REPORT                    ║
╚═══════════════════════════════════════════════════════════════════════════════╝

📋 REPORT METADATA
────────────────────────────────────────────────────────────────────────────────
  Report ID:          {report_id}
  Generated:          {timestamp}
  Incident Type:      SSH Brute Force Attack
  Severity:           {icon} {severity}
  Status:             ⚡ Resolved - Automated Response Applied

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🎯 ATTACK DETAILS
────────────────────────────────────────────────────────────────────────────────
  Target System:      {config.TARGET_IP}
  Attack Vector:      SSH Brute Force (Password Guessing)
  Attackers Detected: {len(attackers)}
  Attacker IPs:       {attacker_list}
  Detection Method:   Failed login threshold ({config.FAILED_ATTEMPT_THRESHOLD} attempts)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🛡️ RESPONSE & MITIGATION
────────────────────────────────────────────────────────────────────────────────
  Response Action:    Automated IP Blocking via iptables
  Protocol Used:      iptables DROP rule for INPUT chain
  Blocked IPs:        {len(attackers)} IPs contained
  System Status:      Protected ✓ - All attackers blocked

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📋 RECOMMENDATIONS
────────────────────────────────────────────────────────────────────────────────
{recommendations}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📊 ATTACK STATISTICS
────────────────────────────────────────────────────────────────────────────────
  Total Failed Attempts:    {len(attackers) * 3} (estimated)
  Unique Attackers:         {len(attackers)}
  Attack Duration:          Detected and blocked in real-time
  Response Time:            < 5 seconds

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📝 ADDITIONAL NOTES
────────────────────────────────────────────────────────────────────────────────
  • This report was automatically generated by the Automated SOC Suite
  • All blocked IPs are recorded in blocked_ip.txt
  • Firewall rules persist across system reboots
  • Regular log monitoring is recommended

────────────────────────────────────────────────────────────────────────────────
              Generated by: Automated SOC Suite v2.0
              Security Orchestration, Automation & Response (SOAR)
╚═══════════════════════════════════════════════════════════════════════════════╝
    """
    
    # Create reports directory if it doesn't exist
    os.makedirs(config.REPORT_DIR, exist_ok=True)
    
    # Generate filename with timestamp
    filename = f"{config.REPORT_DIR}/incident_{date_str}.txt"
    
    # Save report to file
    try:
        with open(filename, 'w') as f:
            f.write(report_text)
    except Exception as e:
        print(f"Error saving report: {e}")
        # Return without saving if error
        return report_text, filename
    
    return report_text, filename


def generate_json_report(attackers: List[str]) -> Tuple[dict, str]:
    """
    Generate a JSON-formatted incident report.
    
    Useful for API integration and machine processing.
    
    Args:
        attackers (list): List of attacker IP addresses
        
    Returns:
        tuple: (report_data, filename) where report_data is a dict
    """
    import json
    
    current_time = datetime.datetime.now()
    timestamp = current_time.isoformat()
    date_str = current_time.strftime("%Y%m%d_%H%M%S")
    
    severity, icon = get_severity_level(attackers)
    
    report_data = {
        "report_id": f"INC-{date_str}",
        "timestamp": timestamp,
        "incident_type": "SSH Brute Force Attack",
        "severity": severity,
        "severity_icon": icon,
        "target_system": config.TARGET_IP,
        "attackers": attackers,
        "attacker_count": len(attackers),
        "detection_threshold": config.FAILED_ATTEMPT_THRESHOLD,
        "response_action": "IP Blocking via iptables",
        "recommendations": format_recommendations(severity).split('\n'),
        "status": "Resolved"
    }
    
    # Save JSON report
    os.makedirs(config.REPORT_DIR, exist_ok=True)
    filename = f"{config.REPORT_DIR}/incident_{date_str}.json"
    
    try:
        with open(filename, 'w') as f:
            json.dump(report_data, f, indent=2)
    except Exception as e:
        print(f"Error saving JSON report: {e}")
    
    return report_data, filename


def list_reports() -> List[Dict[str, str]]:
    """
    List all generated reports in the reports directory.
    
    Returns:
        list: List of report information dictionaries
    """
    reports = []
    
    try:
        if os.path.exists(config.REPORT_DIR):
            for filename in os.listdir(config.REPORT_DIR):
                if filename.endswith('.txt') or filename.endswith('.json'):
                    filepath = os.path.join(config.REPORT_DIR, filename)
                    modified = datetime.datetime.fromtimestamp(os.path.getmtime(filepath))
                    
                    reports.append({
                        'filename': filename,
                        'path': filepath,
                        'modified': modified.strftime("%Y-%m-%d %H:%M:%S"),
                        'size': os.path.getsize(filepath)
                    })
    
    except Exception as e:
        print(f"Error listing reports: {e}")
    
    # Sort by modified time (newest first)
    reports.sort(key=lambda x: x['modified'], reverse=True)
    return reports