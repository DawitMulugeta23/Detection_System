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
import re
import ipaddress
from typing import Tuple, List, Union, Optional
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config
from modules import log_state


# =============================================================================
# SSH CONNECTION MANAGEMENT
# =============================================================================

class SSHConnection:
    """Manages SSH connections with key-based authentication."""
    
    def __init__(self):
        self.client = None
        self.connected = False
    
    def connect(self) -> bool:
        """Establish SSH connection."""
        try:
            # Create SSH client
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Try SSH key first
            key_path = os.path.expanduser(config.SSH_KEY_PATH)
            if os.path.exists(key_path):
                try:
                    # Try different key types
                    for key_class in [paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey]:
                        try:
                            key = key_class.from_private_key_file(key_path)
                            self.client.connect(
                                hostname=config.TARGET_IP,
                                port=config.SSH_PORT,
                                username=config.TARGET_SSH_USER,
                                pkey=key,
                                timeout=10
                            )
                            self.connected = True
                            return True
                        except (paramiko.ssh_exception.SSHException, IOError):
                            continue
                except Exception as e:
                    print(f"Key authentication failed: {e}")
            
            # Fallback to password if provided
            if config.TARGET_SSH_PASS:
                self.client.connect(
                    hostname=config.TARGET_IP,
                    port=config.SSH_PORT,
                    username=config.TARGET_SSH_USER,
                    password=config.TARGET_SSH_PASS,
                    timeout=10
                )
                self.connected = True
                return True
            
            raise Exception("No authentication method available")
            
        except Exception as e:
            print(f"SSH connection failed: {e}")
            self.connected = False
            return False
    
    def execute(self, command: str) -> Tuple[bool, str]:
        """Execute a command on the server."""
        if not self.connected and not self.connect():
            return False, "Failed to connect to server"
        
        try:
            # Build sudo command
            if config.TARGET_SSH_PASS:
                sudo_cmd = f"echo '{config.TARGET_SSH_PASS}' | sudo -S -p '' {command}"
            else:
                sudo_cmd = f"sudo -n {command}"  # No password needed with key auth
            
            stdin, stdout, stderr = self.client.exec_command(sudo_cmd, timeout=30)
            
            # Read output
            output = stdout.read().decode('utf-8', errors='ignore').strip()
            error = stderr.read().decode('utf-8', errors='ignore').strip()
            
            # Check for errors
            if "incorrect password" in error.lower() or "sudo: a password is required" in error.lower():
                return False, f"Authentication error: {error}"
            
            combined_output = output + "\n" + error if error else output
            return True, combined_output
            
        except Exception as e:
            return False, f"Command execution failed: {e}"
    
    def close(self):
        """Close SSH connection."""
        if self.client:
            self.client.close()
        self.connected = False


# Global connection instance
ssh_conn = SSHConnection()


def connect_to_server() -> paramiko.SSHClient:
    """
    Establish SSH connection to the target Ubuntu Server.
    
    Returns:
        paramiko.SSHClient: Connected SSH client object
    """
    if ssh_conn.connect():
        return ssh_conn.client
    raise Exception("Failed to establish SSH connection")


def run_command(command: str) -> Tuple[bool, str]:
    """
    Execute a command on the target server.
    
    Args:
        command (str): Command to execute
        
    Returns:
        tuple: (success, output)
    """
    return ssh_conn.execute(command)


# =============================================================================
# WHITELIST MANAGEMENT
# =============================================================================

def is_whitelisted(ip: str) -> bool:
    """Check if IP is in whitelist."""
    if ip in config.WHITELIST_IPS:
        return True
    
    # Check if IP is local network
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private:
            return True
    except:
        pass
    
    return False


def is_network_whitelisted(cidr: str) -> bool:
    """Check if network CIDR contains whitelisted IPs."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        for whitelist_ip in config.WHITELIST_IPS:
            if ipaddress.ip_address(whitelist_ip) in network:
                return True
    except (ValueError, TypeError):
        pass
    return False


# =============================================================================
# BLOCKLIST MANAGEMENT
# =============================================================================

def save_blocklist(ip: str) -> None:
    """Save an IP or network to the local blocklist file."""
    try:
        with open(config.BLOCKLIST_FILE, 'a') as f:
            f.write(ip + "\n")
    except Exception as e:
        print(f"Error saving to blocklist: {e}")


def get_blocked_rules() -> Union[List[str], str]:
    """Read the local blocklist file to get all blocked IPs/networks."""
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
    """Remove an IP or network from the local blocklist file."""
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
    """Block a single IP address with whitelist and idempotency checks."""
    
    # Whitelist check
    if is_whitelisted(ip):
        return False, f"❌ Cannot block {ip} - IP is whitelisted"
    
    # Check if already blocked
    blocked = get_blocked_rules()
    if blocked != "No active block rules." and ip in blocked:
        return True, f"⚠️ IP {ip} is already blocked. Skipping."
    
    # Build iptables command
    command = f"iptables -A INPUT -s {ip} -j DROP"
    success, output = run_command(command)
    
    if success:
        # Save to local blocklist
        save_blocklist(ip)
        return True, f"✅ Blocked IP {ip}"
    else:
        return False, f"❌ Failed to block IP {ip}: {output}"


def block_network(network_cidr: str) -> Tuple[bool, str]:
    """Block a network/subnet with whitelist check."""
    
    # Whitelist check
    if is_network_whitelisted(network_cidr):
        return False, f"❌ Cannot block network {network_cidr} - Contains whitelisted IPs"
    
    # Check if already blocked
    blocked = get_blocked_rules()
    if blocked != "No active block rules." and network_cidr in blocked:
        return True, f"⚠️ Network {network_cidr} is already blocked. Skipping."
    
    # Build iptables command
    command = f"iptables -A INPUT -s {network_cidr} -j DROP"
    success, output = run_command(command)
    
    if success:
        # Save to local blocklist
        save_blocklist(network_cidr)
        return True, f"✅ Blocked Network {network_cidr}"
    else:
        return False, f"❌ Failed to block network {network_cidr}: {output}"


def unblock_ip(ip: str) -> Tuple[bool, str]:
    """Unblock an IP or network."""
    try:
        # Remove from local blocklist
        if not remove_from_blocklist(ip):
            return False, f"❌ IP {ip} not found in blocklist"
        
        # Delete specific rule (not flush all)
        command = f"iptables -D INPUT -s {ip} -j DROP"
        success, output = run_command(command)
        
        if success:
            return True, f"✅ Unblocked {ip}"
        else:
            return False, f"❌ Failed to unblock {ip}: {output}"
    
    except Exception as e:
        return False, f"❌ Error unblocking {ip}: {e}"


# =============================================================================
# STATEFUL LOG RETRIEVAL
# =============================================================================

def get_logs_stateful(source_key='auth') -> str:
    """
    Retrieve only NEW log entries since last poll using state tracking.
    
    Args:
        source_key (str): Key to identify the log source
        
    Returns:
        str: New log entries
    """
    # Get previous state
    state = log_state.get_state(source_key)
    last_offset = state.get('offset', 0)
    
    # Build command to read from offset
    command = f"wc -c < {config.LOG_FILE_PATH}"
    success, size_output = run_command(command)
    
    if not success:
        return f"ERROR: Failed to get log size: {size_output}"
    
    try:
        current_size = int(size_output.strip())
    except:
        current_size = 0
    
    # If file hasn't grown, return empty
    if current_size <= last_offset:
        return ""
    
    # Read new content
    command = f"tail -c +{last_offset + 1} {config.LOG_FILE_PATH}"
    success, output = run_command(command)
    
    if success:
        # Update state
        log_state.update_state(source_key, current_size)
        return output
    else:
        return f"ERROR: Failed to retrieve logs: {output}"


def get_logs() -> str:
    """
    Retrieve authentication logs from the target server.
    Kept for backward compatibility.
    """
    try:
        # Use stateful reading
        output = get_logs_stateful('auth')
        
        if output and "ERROR:" not in output:
            return output
        else:
            # Fallback to tail command
            command = f"grep -E 'Failed password|Invalid user|authentication failure|Failed publickey' {config.LOG_FILE_PATH} | tail -n {config.LOG_TAIL_LINES}"
            success, output = run_command(command)
            
            if success:
                return output
            else:
                return f"ERROR: Failed to retrieve logs: {output}"
    
    except Exception as e:
        return f"ERROR: Exception retrieving logs: {e}"


def get_all_logs() -> str:
    """Retrieve ALL authentication logs (no limit)."""
    try:
        command = f"grep -E 'Failed password|Invalid user|authentication failure|Failed publickey' {config.LOG_FILE_PATH}"
        success, output = run_command(command)
        
        if success:
            return output
        else:
            return f"ERROR: Failed to retrieve logs: {output}"
    
    except Exception as e:
        return f"ERROR: Exception retrieving logs: {e}"


# =============================================================================
# LOG STREAMING (Real-time)
# =============================================================================

class LogStreamer:
    """Persistent SSH log streaming using tail -F."""
    
    def __init__(self, log_path=None):
        self.log_path = log_path or config.LOG_FILE_PATH
        self.ssh = None
        self.channel = None
        self.stdout = None
        self.is_streaming = False
    
    def start_streaming(self) -> bool:
        """Start streaming logs from server."""
        try:
            if not ssh_conn.connect():
                return False
            
            self.ssh = ssh_conn.client
            transport = self.ssh.get_transport()
            self.channel = transport.open_session()
            
            # Use tail -F to follow the file (don't use sudo for reading)
            command = f"tail -F {self.log_path}"
            self.channel.exec_command(command)
            
            self.stdout = self.channel.makefile('r')
            self.is_streaming = True
            return True
            
        except Exception as e:
            print(f"Failed to start streaming: {e}")
            return False
    
    def read_lines(self, timeout=1.0) -> List[str]:
        """Read available lines from stream."""
        lines = []
        if self.stdout and self.is_streaming:
            import select
            try:
                while select.select([self.stdout], [], [], timeout)[0]:
                    line = self.stdout.readline()
                    if not line:
                        break
                    lines.append(line.strip())
            except Exception as e:
                print(f"Error reading stream: {e}")
                self.is_streaming = False
        
        return lines
    
    def stop_streaming(self):
        """Stop streaming and close connection."""
        self.is_streaming = False
        if self.channel:
            try:
                self.channel.close()
            except:
                pass
        if self.ssh:
            try:
                self.ssh.close()
            except:
                pass


# =============================================================================
# SYSTEM STATUS AND DIAGNOSTICS
# =============================================================================

def get_server_status() -> dict:
    """Get server status information."""
    try:
        # Get uptime
        success, uptime = run_command("uptime -p")
        
        # Get load average
        success, load = run_command("uptime | awk -F'load average:' '{print $2}'")
        
        # Get memory usage
        success, memory = run_command("free -h | grep Mem | awk '{print $3\"/\"$2}'")
        
        # Get disk usage
        success, disk = run_command("df -h / | tail -1 | awk '{print $5}'")
        
        # Get current connections
        success, connections = run_command("ss -tun | wc -l")
        
        # Get SSH service status
        success, ssh_status = run_command("systemctl is-active sshd || systemctl is-active ssh")
        
        return {
            'uptime': uptime.strip() if success else "Unknown",
            'load_average': load.strip() if success else "Unknown",
            'memory_usage': memory.strip() if success else "Unknown",
            'disk_usage': disk.strip() if success else "Unknown",
            'active_connections': connections.strip() if success else "Unknown",
            'ssh_status': ssh_status.strip() if success else "Unknown",
            'status': "Online" if success else "Offline"
        }
    
    except Exception as e:
        return {
            'status': "Error",
            'error': str(e)
        }


def clear_firewall_rules() -> Tuple[bool, str]:
    """Clear all iptables firewall rules."""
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