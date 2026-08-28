#!/usr/bin/env python3
# =============================================================================
# MODULE: responder.py - Security Response Automation
# =============================================================================
# This module handles remote administration of the target server via SSH.
# It implements IP blocking, network containment, and log retrieval functions.
# =============================================================================

import paramiko
import time
import os
from typing import Tuple, List, Union
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config


# =============================================================================
# SSH CONNECTION MANAGEMENT
# =============================================================================

def connect_to_server() -> paramiko.SSHClient:
    """
    Establish SSH connection to the target Ubuntu Server.
    
    This function uses the credentials from config.py to connect.
    It automatically accepts the server's host key (AutoAddPolicy).
    
    Returns:
        paramiko.SSHClient: Connected SSH client object
        
    Raises:
        paramiko.AuthenticationException: If authentication fails
        paramiko.SSHException: If SSH connection fails
        Exception: For other connection errors
    
    Example:
        >>> ssh = connect_to_server()
        >>> ssh.exec_command("uptime")
        >>> ssh.close()
    """
    try:
        # Create SSH client
        ssh = paramiko.SSHClient()
        
        # Automatically accept unknown host keys
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        # Establish connection
        ssh.connect(
            hostname=config.TARGET_IP,
            username=config.TARGET_SSH_USER,
            password=config.TARGET_SSH_PASS,
            timeout=10
        )
        
        return ssh
    
    except paramiko.AuthenticationException:
        raise Exception(f"Authentication failed for user {config.TARGET_SSH_USER}")
    
    except paramiko.SSHException as e:
        raise Exception(f"SSH connection failed: {e}")
    
    except Exception as e:
        raise Exception(f"Connection error: {e}")


def run_command(command: str) -> Tuple[bool, str]:
    """
    Execute a command on the target server with sudo privileges.
    
    Args:
        command (str): Command to execute (without sudo)
        
    Returns:
        tuple: (success, output) where success is bool and output is str
        
    Example:
        >>> success, output = run_command("iptables -L")
        >>> if success:
        >>>     print(output)
    """
    ssh = None
    try:
        # Establish SSH connection
        ssh = connect_to_server()
        
        # Build command with sudo (password piped to sudo)
        # This avoids printing the password to the terminal
        sudo_cmd = f"echo '{config.TARGET_SSH_PASS}' | sudo -S -p '' {command}"
        
        # Execute command
        stdin, stdout, stderr = ssh.exec_command(sudo_cmd)
        
        # Wait for command to complete
        time.sleep(1)
        
        # Read output
        output = stdout.read().decode('utf-8', errors='ignore').strip()
        error = stderr.read().decode('utf-8', errors='ignore').strip()
        
        # Close connection
        ssh.close()
        
        # Check for password error in sudo output
        if "incorrect password" in error.lower():
            return False, "Incorrect server password in config.py"
        
        # Check for command execution errors
        if error and "Permission denied" in error:
            return False, f"Permission denied: {error}"
        
        # Return combined output
        combined_output = output + "\n" + error if error else output
        return True, combined_output
    
    except Exception as e:
        return False, f"Command execution failed: {e}"
    
    finally:
        if ssh:
            try:
                ssh.close()
            except:
                pass


# =============================================================================
# BLOCKLIST MANAGEMENT (Local Source of Truth)
# =============================================================================

def save_blocklist(ip: str) -> None:
    """
    Save an IP or network to the local blocklist file.
    
    Args:
        ip (str): IP address or CIDR network to block
        
    Example:
        >>> save_blocklist("192.168.1.100")
        >>> save_blocklist("192.168.1.0/24")
    """
    try:
        with open(config.BLOCKLIST_FILE, 'a') as f:
            f.write(ip + "\n")
    except Exception as e:
        print(f"Error saving to blocklist: {e}")


def get_blocked_rules() -> Union[List[str], str]:
    """
    Read the local blocklist file to get all blocked IPs/networks.
    
    Returns:
        list: List of blocked IPs/networks
        str: Message if no rules found
        
    Example:
        >>> blocked = get_blocked_rules()
        >>> if blocked != "No active block rules.":
        >>>     print(f"Blocked: {blocked}")
    """
    try:
        if os.path.exists(config.BLOCKLIST_FILE):
            with open(config.BLOCKLIST_FILE, 'r') as f:
                lines = f.readlines()
                ips = [line.strip() for line in lines if line.strip()]
                if ips:
                    return ips
        
        return "No active block rules."
    
    except Exception as e:
        return f"Error reading blocklist: {e}"


def remove_from_blocklist(ip: str) -> bool:
    """
    Remove an IP or network from the local blocklist file.
    
    Args:
        ip (str): IP address or network to remove
        
    Returns:
        bool: True if successful, False otherwise
        
    Example:
        >>> remove_from_blocklist("192.168.1.100")
        True
    """
    try:
        if not os.path.exists(config.BLOCKLIST_FILE):
            return False
        
        # Read all lines
        with open(config.BLOCKLIST_FILE, 'r') as f:
            lines = f.readlines()
        
        # Write back all lines except the one to remove
        with open(config.BLOCKLIST_FILE, 'w') as f:
            for line in lines:
                if line.strip() != ip:
                    f.write(line)
        
        return True
    
    except Exception as e:
        print(f"Error removing from blocklist: {e}")
        return False


# =============================================================================
# RESPONSE ACTIONS
# =============================================================================

def block_ip(ip: str) -> Tuple[bool, str]:
    """
    Block a single IP address using iptables.
    
    This function adds a DROP rule to the INPUT chain for the specified IP.
    It also updates the local blocklist file.
    
    Args:
        ip (str): IP address to block
        
    Returns:
        tuple: (success, message) where success is bool and message is str
        
    Example:
        >>> success, msg = block_ip("192.168.1.100")
        >>> if success:
        >>>     print("IP blocked successfully")
    """
    try:
        # Check if IP is already blocked
        blocked = get_blocked_rules()
        if blocked != "No active block rules." and ip in blocked:
            return True, f"IP {ip} is already blocked."
        
        # Build iptables command
        command = f"iptables -A INPUT -s {ip} -j DROP"
        
        # Execute command
        success, output = run_command(command)
        
        if success:
            # Save to local blocklist
            save_blocklist(ip)
            return True, f"✅ Blocked IP {ip}"
        else:
            return False, f"❌ Failed to block IP {ip}: {output}"
    
    except Exception as e:
        return False, f"❌ Error blocking IP {ip}: {e}"


def block_network(network_cidr: str) -> Tuple[bool, str]:
    """
    Block an entire network/subnet using iptables.
    
    Args:
        network_cidr (str): Network in CIDR notation (e.g., "192.168.1.0/24")
        
    Returns:
        tuple: (success, message) where success is bool and message is str
        
    Example:
        >>> success, msg = block_network("192.168.1.0/24")
        >>> if success:
        >>>     print("Network blocked successfully")
    """
    try:
        # Validate CIDR format
        if '/' not in network_cidr:
            return False, "Invalid CIDR format. Use format: IP/NETMASK"
        
        # Check if network is already blocked
        blocked = get_blocked_rules()
        if blocked != "No active block rules." and network_cidr in blocked:
            return True, f"Network {network_cidr} is already blocked."
        
        # Build iptables command
        command = f"iptables -A INPUT -s {network_cidr} -j DROP"
        
        # Execute command
        success, output = run_command(command)
        
        if success:
            # Save to local blocklist
            save_blocklist(network_cidr)
            return True, f"✅ Blocked Network {network_cidr}"
        else:
            return False, f"❌ Failed to block network {network_cidr}: {output}"
    
    except Exception as e:
        return False, f"❌ Error blocking network {network_cidr}: {e}"


def unblock_ip(ip: str) -> Tuple[bool, str]:
    """
    Unblock an IP or network by flushing all iptables rules.
    
    NOTE: This function flushes ALL iptables rules (iptables -F).
    This is simpler but removes all block rules, not just the specified IP.
    
    Args:
        ip (str): IP address or network to unblock
        
    Returns:
        tuple: (success, message) where success is bool and message is str
        
    Example:
        >>> success, msg = unblock_ip("192.168.1.100")
        >>> if success:
        >>>     print("IP unblocked successfully")
    """
    try:
        # Remove from local blocklist
        if not remove_from_blocklist(ip):
            return False, f"❌ IP {ip} not found in blocklist"
        
        # Flush all iptables rules
        command = "iptables -F"
        success, output = run_command(command)
        
        if success:
            return True, f"✅ Unblocked {ip} (All firewall rules flushed)"
        else:
            return False, f"❌ Failed to unblock {ip}: {output}"
    
    except Exception as e:
        return False, f"❌ Error unblocking {ip}: {e}"


# =============================================================================
# LOG RETRIEVAL
# =============================================================================

def get_logs() -> str:
    """
    Retrieve authentication logs from the target server.
    
    This function SSH's into the target server and reads the auth.log file.
    It returns the raw log data as a string for analysis.
    
    Returns:
        str: Raw log data from the server
        
    Example:
        >>> logs = get_logs()
        >>> if "ERROR:" not in logs:
        >>>     print(f"Retrieved {len(logs.split(chr(10)))} log lines")
    """
    try:
        # Build grep command to filter SSH-related entries
        # Use config.LOG_TAIL_LINES to limit output
        command = (
            f"grep -E 'Failed password|Invalid user|authentication failure|Failed publickey' "
            f"{config.LOG_FILE_PATH} | "
            f"tail -n {config.LOG_TAIL_LINES}"
        )
        
        success, output = run_command(command)
        
        if success:
            return output
        else:
            return f"ERROR: Failed to retrieve logs: {output}"
    
    except Exception as e:
        return f"ERROR: Exception retrieving logs: {e}"


def get_all_logs() -> str:
    """
    Retrieve ALL authentication logs (no limit).
    
    Warning: This may return a very large amount of data.
    Use with caution on servers with large log files.
    
    Returns:
        str: All log data from the server
    """
    try:
        command = (
            f"grep -E 'Failed password|Invalid user|authentication failure|Failed publickey' "
            f"{config.LOG_FILE_PATH}"
        )
        
        success, output = run_command(command)
        
        if success:
            return output
        else:
            return f"ERROR: Failed to retrieve logs: {output}"
    
    except Exception as e:
        return f"ERROR: Exception retrieving logs: {e}"


def clear_firewall_rules() -> Tuple[bool, str]:
    """
    Clear all iptables firewall rules.
    
    This is a destructive operation that removes ALL firewall rules.
    Use with caution!
    
    Returns:
        tuple: (success, message) where success is bool and message is str
    """
    try:
        command = "iptables -F"
        success, output = run_command(command)
        
        if success:
            # Clear blocklist file
            if os.path.exists(config.BLOCKLIST_FILE):
                open(config.BLOCKLIST_FILE, 'w').close()
            
            return True, "✅ All firewall rules cleared"
        else:
            return False, f"❌ Failed to clear rules: {output}"
    
    except Exception as e:
        return False, f"❌ Error clearing rules: {e}"


# =============================================================================
# SYSTEM STATUS AND DIAGNOSTICS
# =============================================================================

def get_server_status() -> dict:
    """
    Get server status information.
    
    Returns:
        dict: Dictionary containing server status information
    """
    try:
        # Get uptime
        success, uptime = run_command("uptime -p")
        
        # Get load average
        success, load = run_command("uptime | awk -F'load average:' '{print $2}'")
        
        # Get memory usage
        success, memory = run_command("free -h | grep Mem | awk '{print $3\"/\"$2}'")
        
        # Get current connections
        success, connections = run_command("ss -tun | wc -l")
        
        return {
            'uptime': uptime.strip() if success else "Unknown",
            'load_average': load.strip() if success else "Unknown",
            'memory_usage': memory.strip() if success else "Unknown",
            'active_connections': connections.strip() if success else "Unknown",
            'status': "Online" if success else "Offline"
        }
    
    except Exception as e:
        return {
            'status': "Error",
            'error': str(e)
        }