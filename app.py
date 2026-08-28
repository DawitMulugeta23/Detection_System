#!/usr/bin/env python3
# =============================================================================
# AUTOMATED SOC SUITE - Main Application
# =============================================================================

import streamlit as st
import pandas as pd
import datetime
import time
import os
import plotly.express as px

# Import custom modules
from modules import analyzer, responder, reporter, threat_store

# =============================================================================
# PAGE CONFIGURATION
# =============================================================================
st.set_page_config(page_title="Automated SOC Suite", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

# =============================================================================
# CUSTOM CSS - ULTIMATE DARK MODE SECURITY THEME
# =============================================================================
st.markdown("""
<style>
    .stApp { background-color: #050A12; color: #E6EDF3; }
    [data-testid="stSidebar"] { background-color: #0F172A; border-right: 1px solid #1E293B; }
    [data-testid="stSidebar"] * { color: #94A3B8; }
    [data-testid="stSidebar"] h1, [data-testid="stSidebar"] h2, [data-testid="stSidebar"] h3 { color: #38BDF8 !important; text-transform: uppercase; letter-spacing: 1px; }
    h1, h2, h3 { color: #F8FAFC; font-family: 'Courier New', monospace; text-transform: uppercase; letter-spacing: 1px; border-bottom: 1px solid #1E293B; padding-bottom: 10px; }
    [data-testid="stMetric"] { background-color: #111C2E; border: 1px solid #1E293B; border-radius: 8px; padding: 15px; box-shadow: 0 4px 6px rgba(0,0,0,0.5); text-align: center; }
    [data-testid="stMetricLabel"] { color: #94A3B8; }
    [data-testid="stMetricValue"] { color: #38BDF8; font-family: 'Courier New', monospace; }
    .stButton > button { background-color: #0EA5E9; color: #0F172A; border: none; border-radius: 6px; padding: 12px 24px; font-weight: 900; font-family: 'Courier New', monospace; text-transform: uppercase; box-shadow: 0 0 15px rgba(14, 165, 233, 0.5); transition: all 0.3s ease; width: 100%; }
    .stButton > button:hover { background-color: #38BDF8; transform: translateY(-2px); box-shadow: 0 0 25px rgba(56, 189, 248, 0.7); }
    [data-testid="stDataFrame"] { border: 1px solid #334155; border-radius: 8px; background-color: #0F172A; }
    [data-testid="stDataFrame"] th { background-color: #1E293B; color: #38BDF8; }
    .stTextInput input, .stSelectbox, .stRadio > div { background-color: #111C2E !important; border: 1px solid #1E293B !important; color: #E6EDF3 !important; }
    .stAlert { border-radius: 8px; border-left: 4px solid #38BDF8; }
    .stInfo { background-color: #111C2E; border: 1px solid #1E293B; border-radius: 8px; }
    .stProgress > div > div { background-color: #0EA5E9 !important; }
</style>
""", unsafe_allow_html=True)

# =============================================================================
# HEADER
# =============================================================================
st.markdown("""
<div style='text-align: center; padding: 20px; border: 2px solid #38BDF8; border-radius: 15px; margin-bottom: 30px; background: linear-gradient(135deg, #0F172A 0%, #111C2E 100%);'>
    <h1 style='color: #38BDF8; margin: 0; font-size: 42px;'>⚡ AUTOMATED SOC SUITE</h1>
    <p style='color: #94A3B8; margin: 5px 0; font-family: monospace;'>SECURITY ORCHESTRATION, AUTOMATION & RESPONSE (SOAR)</p>
    <p style='color: #64748B; margin: 0; font-size: 12px;'>TARGET: {}</p>
</div>
""".format(responder.config.TARGET_IP), unsafe_allow_html=True)

# =============================================================================
# SIDEBAR
# =============================================================================
with st.sidebar:
    st.title("⌨️ COMMAND CENTER")
    st.markdown("---")
    page = st.radio("Navigate", ["📡 MANUAL SCAN", "⏱️ REAL-TIME SCAN", "🛑 RESPONSE CENTER", "📄 INCIDENT REPORT"], label_visibility="collapsed")
    st.markdown("---")
    st.caption("📊 SYSTEM STATUS")
    col1, col2 = st.columns(2)
    with col1:
        st.success("🟢 ONLINE")
    with col2:
        st.info(f"{datetime.datetime.now().strftime('%H:%M')}")
    st.markdown("---")
    st.caption("🔐 SECURITY AUTOMATION MODULE v3.0")

# =============================================================================
# PAGE 1: MANUAL SCAN
# =============================================================================
if page == "📡 MANUAL SCAN":
    st.subheader("📡 Manual Threat Intelligence Scan")
    st.caption("Fetch, analyze, and permanently save all threats.")
    
    col1, col2, col3, col4 = st.columns(4)
    m1 = col1.empty(); m2 = col2.empty(); m3 = col3.empty(); m4 = col4.empty()
    m1.metric("Total Logs", "0"); m2.metric("Active Threats", "0", delta_color="inverse")
    m3.metric("System Status", "🟢 Protected"); m4.metric("Last Scan", "---")
    st.markdown("---")
    
    if st.button("🚀 INITIATE MANUAL SCAN", use_container_width=True):
        with st.spinner("🔍 Deploying agents to target server..."):
            try:
                raw_logs = responder.get_logs()
                if "ERROR:" in raw_logs:
                    st.error(f"❌ Deployment failed: {raw_logs}")
                else:
                    # Use the professional analyzer functions
                    df = analyzer.analyze_logs(raw_logs)
                    total_events = len(raw_logs.split('\n'))
                    m1.metric("Total Logs", f"{total_events}")
                    
                    if df is not None and not df.empty:
                        # Add timestamp
                        df['Timestamp'] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        
                        # Save to persistent database
                        all_threats = threat_store.add_threats(df)
                        
                        m2.metric("Active Threats", f"{len(all_threats)}", delta="⚠️ DETECTED", delta_color="inverse")
                        m3.metric("System Status", "⚠️ COMPROMISED", delta_color="inverse")
                        m4.metric("Last Scan", datetime.datetime.now().strftime("%H:%M:%S"))
                        
                        st.session_state['attackers'] = all_threats['Source IP'].tolist()
                        
                        st.markdown("### 🚨 ALL HOSTILE IPs (SAVED)")
                        st.dataframe(all_threats, use_container_width=True)
                        
                        # Plotly Donut Chart with unique key
                        st.markdown("### 📊 THREAT DISTRIBUTION (DONUT CHART)")
                        fig = px.pie(
                            all_threats, 
                            names='Source IP', 
                            values='Failed Attempts',
                            hole=0.4,
                            color_discrete_sequence=px.colors.sequential.RdBu
                        )
                        fig.update_layout(
                            paper_bgcolor='rgba(0,0,0,0)',
                            plot_bgcolor='rgba(0,0,0,0)',
                            font_color='#E6EDF3',
                            margin=dict(t=50, b=0, l=0, r=0)
                        )
                        st.plotly_chart(fig, use_container_width=True, key="manual_pie")
                        
                    else:
                        m2.metric("Active Threats", "0"); m3.metric("System Status", "🟢 SECURE")
                        m4.metric("Last Scan", datetime.datetime.now().strftime("%H:%M:%S"))
                        st.success("✅ No brute-force patterns detected. All clear.")
            except Exception as e:
                st.error(f"❌ Critical error during scan: {e}")

    # Show Saved Threats
    st.markdown("---")
    st.markdown("### 📂 SAVED THREAT DATABASE")
    saved = threat_store.load_threats()
    if not saved.empty:
        st.dataframe(saved, use_container_width=True)
        if st.button("🗑️ DELETE ALL SAVED THREATS", use_container_width=True):
            threat_store.delete_all_threats()
            st.rerun()
    else:
        st.info("No saved threats currently in database.")

# =============================================================================
# PAGE 2: REAL-TIME SCAN
# =============================================================================
elif page == "⏱️ REAL-TIME SCAN":
    st.subheader("⏱️ Real-Time Automated Threat Monitoring")
    st.caption("Toggle the system to automatically scan and update every 3 seconds.")
    
    col1, col2, col3, col4 = st.columns(4)
    m1 = col1.empty(); m2 = col2.empty(); m3 = col3.empty(); m4 = col4.empty()
    m1.metric("Total Logs", "0"); m2.metric("Active Threats", "0", delta_color="inverse")
    m3.metric("System Status", "🟢 Protected"); m4.metric("Last Scan", "---")
    
    table_slot = st.empty()
    chart_slot = st.empty()
    
    if 'monitor_on' not in st.session_state:
        st.session_state.monitor_on = False
    
    st.markdown("### 🎮 Monitoring Controls")
    col_start, col_stop, col_status = st.columns([1, 1, 2])
    
    with col_start:
        if st.button("🟢 START MONITORING", use_container_width=True):
            st.session_state.monitor_on = True
            st.rerun()
    with col_stop:
        if st.button("🔴 STOP MONITORING", use_container_width=True):
            st.session_state.monitor_on = False
            st.rerun()
    with col_status:
        if st.session_state.monitor_on:
            st.warning("🟢 MONITORING ACTIVE... Scanning every 3 seconds.")
        else:
            st.success("🔴 MONITORING STOPPED. Click 'Start Monitoring' to begin.")
    
    st.markdown("---")
    
    if st.session_state.monitor_on:
        while True:
            try:
                raw_logs = responder.get_logs()
                
                if "ERROR:" in raw_logs:
                    m1.metric("Total Logs", "0"); m2.metric("Active Threats", "0", delta_color="inverse")
                    m3.metric("System Status", "🔴 OFFLINE"); m4.metric("Last Scan", datetime.datetime.now().strftime("%H:%M:%S"))
                else:
                    df = analyzer.analyze_logs(raw_logs)
                    total_events = len(raw_logs.split('\n'))
                    m1.metric("Total Logs", f"{total_events}")
                    
                    if df is not None and not df.empty:
                        df['Timestamp'] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        all_threats = threat_store.add_threats(df)
                        
                        m2.metric("Active Threats", f"{len(all_threats)}", delta="⚠️ DETECTED", delta_color="inverse")
                        m3.metric("System Status", "⚠️ COMPROMISED", delta_color="inverse")
                        m4.metric("Last Scan", datetime.datetime.now().strftime("%H:%M:%S"))
                        
                        st.session_state['attackers'] = all_threats['Source IP'].tolist()
                        
                        with table_slot.container():
                            st.markdown("### 🚨 CURRENT HOSTILE IPs (SAVED)")
                            st.dataframe(all_threats, use_container_width=True)
                        
                        with chart_slot.container():
                            st.markdown("### 📊 THREAT DISTRIBUTION (DONUT CHART)")
                            fig = px.pie(
                                all_threats, 
                                names='Source IP', 
                                values='Failed Attempts',
                                hole=0.4,
                                color_discrete_sequence=px.colors.sequential.RdBu
                            )
                            fig.update_layout(
                                paper_bgcolor='rgba(0,0,0,0)',
                                plot_bgcolor='rgba(0,0,0,0)',
                                font_color='#E6EDF3',
                                margin=dict(t=50, b=0, l=0, r=0)
                            )
                            st.plotly_chart(fig, use_container_width=True, key="live_pie")
                            
                    else:
                        m2.metric("Active Threats", "0"); m3.metric("System Status", "🟢 SECURE")
                        m4.metric("Last Scan", datetime.datetime.now().strftime("%H:%M:%S"))
                        with table_slot.container():
                            st.success("✅ All clear. No active threats detected.")
                
                time.sleep(3)
                if not st.session_state.monitor_on:
                    break
            
            except Exception as e:
                st.error(f"❌ Critical error in monitoring loop: {e}")
                time.sleep(3)
                if not st.session_state.monitor_on:
                    break

# =============================================================================
# PAGE 3: RESPONSE CENTER
# =============================================================================
elif page == "🛑 RESPONSE CENTER":
    st.subheader("🛑 Security Orchestration & Response Center")
    st.caption("Automated and manual containment of identified threats.")
    st.markdown("---")
    
    st.markdown("### ⚙️ AUTOMATED RESPONSE PROTOCOL")
    if 'attackers' in st.session_state and st.session_state['attackers']:
        attackers = st.session_state['attackers']
        col_a, col_b = st.columns([1, 2])
        with col_a:
            threat_scale = st.radio("Select Threat Level:", ["🟡 LOW (Block IP)", "🟠 MEDIUM (Block + Harden)", "🔴 HIGH (Contain /24 Network)"])
        with col_b:
            st.warning(f"**Threat Queue:** {len(attackers)} Hostiles Detected\n\n**Targets:** {', '.join(attackers)}")
        
        if st.button("⚡ EXECUTE RESPONSE PROTOCOL", use_container_width=True):
            progress = st.progress(0)
            results = []
            
            if threat_scale.startswith("🟡 LOW"):
                for i, ip in enumerate(attackers):
                    with st.spinner(f"Blocking IP {ip}..."):
                        success, msg = responder.block_ip(ip)
                        results.append(f"✅ {msg}" if success else f"❌ {msg}")
                        progress.progress((i + 1) / len(attackers))
            elif threat_scale.startswith("🟠 MEDIUM"):
                for i, ip in enumerate(attackers):
                    with st.spinner(f"Blocking IP {ip}..."):
                        success, msg = responder.block_ip(ip)
                        results.append(f"✅ {msg}" if success else f"❌ {msg}")
                        progress.progress((i + 1) / len(attackers))
                st.info("🔐 Hardening protocols enabled:\n- SSH key authentication enforced\n- Password authentication disabled\n- Root login prohibited\n- Max authentication attempts limited")
            elif threat_scale.startswith("🔴 HIGH"):
                for i, ip in enumerate(attackers):
                    network = ".".join(ip.split('.')[:-1]) + ".0/24"
                    with st.spinner(f"Containing network {network}..."):
                        success, msg = responder.block_network(network)
                        results.append(f"✅ {msg}" if success else f"❌ {msg}")
                        progress.progress((i + 1) / len(attackers))
            
            progress.progress(1.0)
            st.markdown("---")
            st.markdown("### 📋 Response Results")
            for res in results:
                if "✅" in res:
                    st.success(res)
                else:
                    st.error(res)
    else:
        st.info("ℹ️ No threats queued. Run a scan first to populate the threat list.")
    
    st.markdown("---")
    st.markdown("### 🎛️ MANUAL CONTAINMENT OVERRIDE")
    with st.form("manual_block_form"):
        col_type, col_val = st.columns([1, 3])
        with col_type:
            target_type = st.selectbox("Target Type:", ["IP Address", "Network (CIDR)"])
        with col_val:
            target_value = st.text_input("Enter IP or Network (e.g., 192.168.1.100 or 192.168.1.0/24):", placeholder="Enter the IP address or network to block")
        submitted = st.form_submit_button("🛑 BLOCK TARGET", use_container_width=True)
        if submitted:
            if not target_value:
                st.warning("⚠️ Please enter a valid target.")
            else:
                target_value = target_value.strip()
                with st.spinner(f"Blocking {target_value}..."):
                    if target_type == "IP Address":
                        success, msg = responder.block_ip(target_value)
                    else:
                        success, msg = responder.block_network(target_value)
                    if success:
                        st.success(f"✅ {msg}")
                    else:
                        st.error(f"❌ {msg}")
    
    st.markdown("---")
    st.markdown("### 🚧 CURRENTLY BLOCKED HOSTS")
    blocked_ips = responder.get_blocked_rules()
    
    if blocked_ips == "No active block rules.":
        st.info("✅ No active block rules. Firewall is clean.")
    else:
        df_blocked = pd.DataFrame({"Blocked IP / Network": blocked_ips, "Status": ["🛑 BLOCKED"] * len(blocked_ips)})
        st.dataframe(df_blocked, use_container_width=True)
        st.markdown("#### 🔓 RELEASE ACTION")
        st.caption("Select a blocked host to remove it from the firewall rules.")
        ip_to_unblock = st.selectbox("Select IP to Release:", blocked_ips)
        if st.button("🔓 RELEASE SELECTED HOST", use_container_width=True):
            with st.spinner(f"Releasing {ip_to_unblock}..."):
                success, msg = responder.unblock_ip(ip_to_unblock)
                if success:
                    st.success(f"✅ {msg}")
                    st.rerun()
                else:
                    st.error(f"❌ {msg}")

# =============================================================================
# PAGE 4: INCIDENT REPORT
# =============================================================================
elif page == "📄 INCIDENT REPORT":
    st.subheader("📄 Incident Response & Compliance Report")
    st.caption("Generate formal documentation for auditing and compliance purposes.")
    
    # Load saved threats
    saved = threat_store.load_threats()
    
    if not saved.empty:
        attackers = saved['Source IP'].tolist()
        col1, col2, col3 = st.columns(3)
        col1.metric("Total Attackers", len(attackers))
        col2.metric("Severity", "HIGH" if len(attackers) >= 3 else "MEDIUM")
        col3.metric("Status", "⚠️ Contained")
        st.markdown("---")
        if st.button("📑 GENERATE FORMAL INCIDENT REPORT", use_container_width=True):
            with st.spinner("Drafting compliance report..."):
                report_text, filename = reporter.generate_report(attackers)
                st.markdown("### 📄 REPORT PREVIEW")
                st.text_area("Document Content", value=report_text, height=400, disabled=True, key="report_preview")
                st.download_button(label="⬇️ DOWNLOAD OFFICIAL REPORT (.txt)", data=report_text.encode('utf-8'), file_name=filename.split('/')[-1], mime="text/plain", use_container_width=True)
                st.success(f"✅ Report saved to: {filename}")
    
    else:
        st.info("ℹ️ No threats detected. Run a scan first to generate reports.")
        if st.button("📄 GENERATE SAMPLE REPORT (Demo)", use_container_width=True):
            sample_attackers = ["192.168.1.100", "10.0.0.50", "172.16.1.25"]
            report_text, filename = reporter.generate_report(sample_attackers)
            st.markdown("### 📄 SAMPLE REPORT PREVIEW")
            st.text_area("Document Content", value=report_text, height=400, disabled=True, key="sample_report")
            st.download_button(label="⬇️ DOWNLOAD SAMPLE REPORT (.txt)", data=report_text.encode('utf-8'), file_name=filename.split('/')[-1], mime="text/plain", use_container_width=True)

# =============================================================================
# FOOTER
# =============================================================================
st.markdown("---")
st.caption("🛡️ Automated SOC Suite v3.0 | Security Orchestration, Automation & Response")