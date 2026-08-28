#!/usr/bin/env python3
"""
Test script to simulate SSH brute force attacks for testing the SOC Suite.
"""

import paramiko
import time
import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import config

def simulate_attack(target_ip, attempts=10):
    """
    Simulate SSH brute force attacks against the target server.
    """
    print("🚀 Starting SSH attack simulation")
    print(f"🎯 Target: {target_ip}")
    print(f"📊 Attempts: {attempts}")
    print("-" * 40)
    
    success_count = 0
    fail_count = 0
    
    for i in range(attempts):
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Try to connect with wrong credentials
            ssh.connect(
                target_ip,
                username=f"testuser{i}",
                password="wrongpassword123",
                timeout=5
            )
            # If connection succeeds (shouldn't happen)
            print(f"✅ Attempt {i+1}: Connection SUCCEEDED (Unexpected!)")
            success_count += 1
            ssh.close()
            
        except paramiko.AuthenticationException:
            print(f"❌ Attempt {i+1}: Authentication FAILED (Expected)")
            fail_count += 1
        except Exception as e:
            print(f"⚠️ Attempt {i+1}: Error: {e}")
            fail_count += 1
        
        time.sleep(0.5)  # Small delay between attempts
    
    print("-" * 40)
    print("📊 Simulation Results:")
    print(f"✅ Successful connections: {success_count}")
    print(f"❌ Failed attempts: {fail_count}")
    print(f"📈 Total attempts: {attempts}")
    
    if fail_count >= config.FAILED_ATTEMPT_THRESHOLD:
        print("🚨 WARNING: Attack threshold exceeded! Check SOC Suite dashboard.")
    else:
        print("✅ Attack attempts below detection threshold.")

if __name__ == "__main__":
    target = config.TARGET_IP
    simulate_attack(target, attempts=15)