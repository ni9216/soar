import os
import json
import requests
import nmap
import smtplib
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from dotenv import load_dotenv
import vt


# Load environment variables first
load_dotenv()


# Configuration - load AFTER environment variables
SLACK_WEBHOOK = os.getenv('SLACK_WEBHOOK_URL')
VT_API_KEY = os.getenv('VT_API_KEY')
EMAIL_HOST = os.getenv('EMAIL_HOST')
EMAIL_PORT = os.getenv('EMAIL_PORT')
EMAIL_USER = os.getenv('EMAIL_USER')
EMAIL_PASS = os.getenv('EMAIL_PASS')


# Global variables
incidents = []
scan_results = []


# ============================================
# SLACK INTEGRATION
# ============================================


def send_slack_alert(incident, message_type="created"):
    """Send incident alert to Slack"""
    if not SLACK_WEBHOOK:
        print("   ⚠️  Slack webhook not configured (check .env file)")
        return False
   
    severity_emoji = {
        'CRITICAL': '🔴',
        'HIGH': '🟠',
        'MEDIUM': '🟡',
        'LOW': '🟢'
    }
   
    type_emoji = {
        'phishing': '🎣',
        'malware': '🦠',
        'brute_force': '🔨',
        'data_leak': '💧',
        'network_scan': '🔍',
        'open_ports': '🚪'
    }
   
    sev_emoji = severity_emoji.get(incident['severity'], '⚪')
    type_emoji_icon = type_emoji.get(incident['type'], '⚠️')
   
    if message_type == "created":
        color = "#ff0000" if incident['severity'] == 'CRITICAL' else "#ff9900" if incident['severity'] == 'HIGH' else "#ffcc00"
    elif message_type == "resolved":
        color = "#36a64f"
    else:
        color = "#3AA3E3"
   
    message = {
        "text": f"{sev_emoji} Incident #{incident['id']}: {incident['title']}",
        "attachments": [{
            "color": color,
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{type_emoji_icon} Incident #{incident['id']}: {incident['title']}"
                    }
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Severity:*\n{sev_emoji} {incident['severity']}"},
                        {"type": "mrkdwn", "text": f"*Type:*\n{type_emoji_icon} {incident['type']}"},
                        {"type": "mrkdwn", "text": f"*Status:*\n{incident['status']}"},
                        {"type": "mrkdwn", "text": f"*Time:*\n{incident['created_at']}"}
                    ]
                }
            ]
        }]
    }
   
    if message_type == "resolved" and 'actions' in incident and incident['actions']:
        actions_text = "\n".join([f"✓ {action}" for action in incident['actions']])
        message["attachments"][0]["blocks"].append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Actions Taken:*\n{actions_text}"
            }
        })
   
    try:
        response = requests.post(SLACK_WEBHOOK, json=message, timeout=5)
        if response.status_code == 200:
            print(f"   ✅ Slack alert sent")
            return True
        else:
            print(f"   ❌ Slack failed: HTTP {response.status_code}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"   ❌ Slack error: {e}")
        return False


# ============================================
# EMAIL ALERTING
# ============================================


def send_email_alert(incident, recipients=None):
    """Send email alert for critical incidents"""
    if not all([EMAIL_HOST, EMAIL_PORT, EMAIL_USER, EMAIL_PASS]):
        print("   ⚠️  Email configuration incomplete (check .env file)")
        return False
   
    # Default to the configured email if no recipients provided
    if not recipients:
        recipients = [EMAIL_USER]
   
    # Create meaningful subject based on severity
    prefix = "🔴 CRITICAL" if incident['severity'] == "CRITICAL" else "🟠 HIGH" if incident['severity'] == "HIGH" else "🟡 MEDIUM"
    subject = f"{prefix} Security Incident #{incident['id']}: {incident['title'][:50]}"
   
    # Build the email body
    body = f"""
SECURITY INCIDENT ALERT
==================================================
Incident ID: #{incident['id']}
Title: {incident['title']}
Severity: {incident['severity']}
Type: {incident['type']}
Status: {incident['status']}
Time: {incident['created_at']}
==================================================


Actions Taken:
"""
   
    if 'actions' in incident and incident['actions']:
        for action in incident['actions']:
            body += f"✓ {action}\n"
    else:
        body += "No actions taken yet\n"
   
    # Add threat intelligence if available
    if 'threat_intel' in incident:
        body += "\nThreat Intelligence:\n"
        for intel in incident['threat_intel']:
            if 'url' in intel:
                status = "MALICIOUS" if intel.get('malicious', 0) > 0 else "Clean"
                body += f"• URL: {intel['url']} - {status} ({intel.get('malicious', 0)} detections)\n"
            elif 'file_hash' in intel:
                status = "MALICIOUS" if intel.get('malicious', 0) > 0 else "Clean"
                body += f"• Hash: {intel['file_hash']} - {status} ({intel.get('malicious', 0)} detections)\n"
   
    body += """
==================================================
This is an automated alert from your SOAR system.
"""
   
    try:
        message = MIMEMultipart()
        message['Subject'] = subject
        message['From'] = EMAIL_USER
        message['To'] = ", ".join(recipients)
       
        message.attach(MIMEText(body, 'plain'))
       
        # Connect to SMTP server and send email
        with smtplib.SMTP(EMAIL_HOST, int(EMAIL_PORT)) as server:
            server.starttls()
            server.login(EMAIL_USER, EMAIL_PASS)
            server.send_message(message)
       
        print(f"   ✅ Email alert sent to {', '.join(recipients)}")
        return True
   
    except Exception as e:
        print(f"   ❌ Email error: {e}")
        return False


def should_send_email(incident):
    """Determine if this incident warrants an email alert"""
    # Always alert on CRITICAL incidents
    if incident['severity'] == 'CRITICAL':
        return True
   
    # Alert on HIGH severity for certain types
    if incident['severity'] == 'HIGH' and incident['type'] in ['malware', 'data_leak']:
        return True
   
    # Alert if threat intelligence confirms malicious
    if 'threat_intel' in incident:
        for intel in incident['threat_intel']:
            if intel.get('malicious', 0) > 2:  # More than 2 engines detected it
                return True
   
    return False


def send_daily_summary(recipients=None):
    """Send daily summary of all incidents"""
    if not incidents:
        print("\n📭 No incidents to summarize.")
        return False
   
    if not all([EMAIL_HOST, EMAIL_PORT, EMAIL_USER, EMAIL_PASS]):
        print("⚠️  Email configuration incomplete (check .env file)")
        return False
   
    # Default to the configured email if no recipients provided
    if not recipients:
        recipients = [EMAIL_USER]
   
    # Count incidents by severity
    severity_counts = {
        'CRITICAL': 0,
        'HIGH': 0,
        'MEDIUM': 0,
        'LOW': 0
    }
   
    # Count by type
    type_counts = {}
   
    # Count by status
    status_counts = {
        'NEW': 0,
        'RESOLVED': 0
    }
   
    # Get today's incidents
    today = datetime.now().strftime('%Y-%m-%d')
    today_incidents = [i for i in incidents if i['created_at'].startswith(today)]
   
    for inc in incidents:
        severity_counts[inc['severity']] = severity_counts.get(inc['severity'], 0) + 1
        type_counts[inc['type']] = type_counts.get(inc['type'], 0) + 1
        status_counts[inc['status']] = status_counts.get(inc['status'], 0) + 1
   
    # Build email body
    subject = f"🔒 Security Incidents Daily Summary - {today}"
   
    body = f"""
SECURITY INCIDENTS DAILY SUMMARY
==================================================
Date: {today}
Total Incidents: {len(incidents)}
New Today: {len(today_incidents)}
==================================================


INCIDENTS BY SEVERITY:
🔴 Critical: {severity_counts['CRITICAL']}
🟠 High:     {severity_counts['HIGH']}
🟡 Medium:   {severity_counts['MEDIUM']}
🟢 Low:      {severity_counts['LOW']}


INCIDENTS BY STATUS:
✅ Resolved: {status_counts.get('RESOLVED', 0)}
🔄 Open:     {status_counts.get('NEW', 0)}


TOP INCIDENT TYPES:
"""
   
    # Add top incident types
    for inc_type, count in sorted(type_counts.items(), key=lambda x: x[1], reverse=True):
        body += f"• {inc_type}: {count}\n"
   
    # Add recent incidents
    body += "\nRECENT INCIDENTS:\n"
    for inc in sorted(incidents, key=lambda x: x['id'], reverse=True)[:5]:
        status_icon = "✅" if inc['status'] == "RESOLVED" else "🔄"
        body += f"{status_icon} #{inc['id']} - {inc['severity']} - {inc['title'][:50]}\n"
   
    body += """
==================================================
This is an automated summary from your SOAR system.
"""
   
    # Send email
    try:
        message = MIMEMultipart()
        message['Subject'] = subject
        message['From'] = EMAIL_USER
        message['To'] = ", ".join(recipients)
       
        message.attach(MIMEText(body, 'plain'))
       
        with smtplib.SMTP(EMAIL_HOST, int(EMAIL_PORT)) as server:
            server.starttls()
            server.login(EMAIL_USER, EMAIL_PASS)
            server.send_message(message)
       
        print(f"\n✅ Daily summary sent to {', '.join(recipients)}")
        return True
   
    except Exception as e:
        print(f"\n❌ Email error: {e}")
        return False


# ============================================
# VIRUSTOTAL INTEGRATION
# ============================================


def check_url_virustotal(url):
    """Check URL reputation in VirusTotal"""
    if not VT_API_KEY:
        print("   ⚠️  VirusTotal API key not configured")
        return None
   
    print(f"\n🔍 Checking URL in VirusTotal: {url}")
   
    try:
        client = vt.Client(VT_API_KEY)
        url_id = vt.url_id(url)
       
        try:
            # Try to get analysis
            url_obj = client.get_object(f"/urls/{url_id}")
            stats = url_obj.last_analysis_stats
           
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            harmless = stats.get('harmless', 0)
           
            result = {
                'url': url,
                'malicious': malicious,
                'suspicious': suspicious,
                'harmless': harmless,
                'total_score': malicious + suspicious,
                'source': 'VirusTotal'
            }
           
            print(f"   📊 Results:")
            print(f"      🔴 Malicious: {malicious}")
            print(f"      🟠 Suspicious: {suspicious}")
            print(f"      🟢 Harmless: {harmless}")
           
            if malicious > 0:
                print(f"      ⚠️ WARNING: URL detected as malicious by {malicious} engines!")
           
            client.close()
            return result
           
        except vt.error.NotFoundError:
            # URL not analyzed yet, submit for analysis
            print(f"   🔄 URL not analyzed yet, submitting for analysis...")
            url_analysis = client.scan_url(url)
           
            result = {
                'url': url,
                'analysis_id': url_analysis.id,
                'source': 'VirusTotal',
                'status': 'submitted'
            }
           
            client.close()
            return result
   
    except Exception as e:
        print(f"   ❌ VirusTotal check failed: {e}")
        if 'client' in locals():
            client.close()
        return None


def check_file_hash_virustotal(file_hash):
    """Check file hash reputation in VirusTotal"""
    if not VT_API_KEY:
        print("   ⚠️  VirusTotal API key not configured")
        return None
   
    print(f"\n🔍 Checking file hash in VirusTotal: {file_hash}")
   
    try:
        client = vt.Client(VT_API_KEY)
       
        try:
            file_obj = client.get_object(f"/files/{file_hash}")
            stats = file_obj.last_analysis_stats
           
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
           
            result = {
                'file_hash': file_hash,
                'malicious': malicious,
                'suspicious': suspicious,
                'total_detections': malicious + suspicious,
                'source': 'VirusTotal'
            }
           
            # If malicious, get some additional info
            if malicious > 0:
                result['type'] = file_obj.type if hasattr(file_obj, 'type') else 'unknown'
                result['name'] = file_obj.meaningful_name if hasattr(file_obj, 'meaningful_name') else 'unknown'
               
                # Get names from a few AV vendors
                detections = []
                for vendor, result_data in file_obj.last_analysis_results.items():
                    if result_data.get('category') == 'malicious':
                        detections.append(f"{vendor}: {result_data.get('result', 'malware')}")
                        if len(detections) >= 3:  # Just get top 3
                            break
                       
                result['detections'] = detections
           
            print(f"   📊 Results:")
            print(f"      🔴 Malicious: {malicious}")
            print(f"      🟠 Suspicious: {suspicious}")
           
            if malicious > 0:
                print(f"      ⚠️ WARNING: File detected as malicious by {malicious} engines!")
           
            client.close()
            return result
           
        except vt.error.NotFoundError:
            print(f"   ❌ File hash not found in VirusTotal database")
            client.close()
            return None
           
    except Exception as e:
        print(f"   ❌ VirusTotal check failed: {e}")
        if 'client' in locals():
            client.close()
        return None


# ============================================
# NMAP NETWORK SCANNING
# ============================================


def perform_nmap_scan(target, scan_type="basic"):
    """Perform Nmap network scan on target"""
    print(f"\n🔍 Starting Nmap scan on {target}")
    
    try:
        nm = nmap.PortScanner()
        
        # Define scan types
        scan_arguments = {
            'basic': '-sV -p-',
            'aggressive': '-sV -sC -p- -O',
            'quick': '-F -sV',
            'comprehensive': '-sV -sC -p- -O -A',
            'stealth': '-sS -p-'
        }
        
        args = scan_arguments.get(scan_type, '-sV -p-')
        
        print(f"   📋 Scan type: {scan_type}")
        print(f"   🎯 Arguments: {args}")
        
        # Perform the scan
        nm.scan(hosts=target, arguments=args, sudo=True)
        
        scan_data = {
            'target': target,
            'scan_type': scan_type,
            'timestamp': datetime.now().isoformat(),
            'hosts': {}
        }
        
        # Process results
        for host in nm.all_hosts():
            host_data = {
                'status': nm[host].state(),
                'protocols': {}
            }
            
            for proto in nm[host].all_protocols():
                ports = nm[host][proto].keys()
                host_data['protocols'][proto] = {}
                
                for port in ports:
                    port_info = nm[host][proto][port]
                    host_data['protocols'][proto][port] = {
                        'state': port_info['state'],
                        'name': port_info.get('name', 'unknown'),
                        'product': port_info.get('product', ''),
                        'version': port_info.get('version', '')
                    }
            
            scan_data['hosts'][host] = host_data
            
            print(f"\n   Host: {host} ({nm[host].state()})")
            for proto in nm[host].all_protocols():
                ports = nm[host][proto].keys()
                for port in sorted(ports):
                    port_info = nm[host][proto][port]
                    print(f"      Port {port}/{proto}: {port_info['state']} ({port_info.get('name', 'unknown')})")
                    if port_info.get('product'):
                        print(f"         Product: {port_info['product']} {port_info.get('version', '')}")
        
        scan_results.append(scan_data)
        print(f"\n   ✅ Nmap scan completed")
        return scan_data
        
    except Exception as e:
        print(f"   ❌ Nmap scan failed: {e}")
        return None


def analyze_nmap_results(scan_data):
    """Analyze Nmap scan results for security issues"""
    print(f"\n📊 Analyzing Nmap results for {scan_data['target']}")
    
    incidents_found = []
    risky_ports = [21, 23, 3389, 445, 135, 139]  # FTP, Telnet, RDP, SMB, RPC, NetBIOS
    
    for host, host_data in scan_data['hosts'].items():
        # Check for risky open ports
        for proto, ports in host_data['protocols'].items():
            for port, port_info in ports.items():
                if port_info['state'] == 'open' and int(port) in risky_ports:
                    severity = 'HIGH' if int(port) in [445, 3389] else 'MEDIUM'
                    
                    incident = {
                        'id': len(incidents) + 1,
                        'type': 'open_ports',
                        'title': f'Risky open port detected on {host}',
                        'description': f'Port {port}/{proto} ({port_info["name"]}) is open on {host}',
                        'severity': severity,
                        'status': 'NEW',
                        'created_at': datetime.now().isoformat(),
                        'host': host,
                        'port': port,
                        'protocol': proto,
                        'service': port_info.get('name', 'unknown'),
                        'actions': []
                    }
                    
                    incidents_found.append(incident)
                    incidents.append(incident)
                    
                    print(f"   ⚠️ {severity}: Port {port}/{proto} open on {host}")
    
    return incidents_found


def check_for_open_ports(target):
    """Check target for commonly exploited open ports"""
    print(f"\n🚪 Checking for open ports on {target}")
    
    # Use quick nmap scan
    scan_data = perform_nmap_scan(target, scan_type="quick")
    
    if scan_data:
        incidents_found = analyze_nmap_results(scan_data)
        return incidents_found
    
    return []


# ============================================
# INCIDENT MANAGEMENT
# ============================================


def create_incident(title, incident_type, severity, description=""):
    """Create new security incident"""
    incident_id = len(incidents) + 1
    
    incident = {
        'id': incident_id,
        'title': title,
        'type': incident_type,
        'severity': severity,
        'description': description,
        'status': 'NEW',
        'created_at': datetime.now().isoformat(),
        'actions': [],
        'threat_intel': []
    }
    
    incidents.append(incident)
    
    print(f"\n✅ Incident #{incident_id} created: {title}")
    
    # Send alerts
    send_slack_alert(incident, message_type="created")
    if should_send_email(incident):
        send_email_alert(incident)
    
    return incident


def resolve_incident(incident_id, actions_taken=None):
    """Mark incident as resolved"""
    for incident in incidents:
        if incident['id'] == incident_id:
            incident['status'] = 'RESOLVED'
            if actions_taken:
                incident['actions'] = actions_taken
            
            print(f"\n✅ Incident #{incident_id} marked as resolved")
            send_slack_alert(incident, message_type="resolved")
            return incident
    
    print(f"\n❌ Incident #{incident_id} not found")
    return None


def list_incidents(status=None):
    """List all incidents or filter by status"""
    filtered = incidents
    
    if status:
        filtered = [i for i in incidents if i['status'] == status]
    
    print(f"\n📋 Total Incidents: {len(filtered)}")
    
    for inc in filtered:
        status_icon = "✅" if inc['status'] == "RESOLVED" else "🔄"
        severity_icon = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢'}.get(inc['severity'], '⚪')
        
        print(f"{status_icon} #{inc['id']} - {severity_icon} {inc['severity']} - {inc['title']}")
    
    return filtered


# ============================================
# MAIN MENU
# ============================================


def main_menu():
    """Display main menu and handle user input"""
    while True:
        print("\n" + "="*50)
        print("🛡️  SOAR SYSTEM v4.0")
        print("="*50)
        print("1. Create Incident")
        print("2. List Incidents")
        print("3. Resolve Incident")
        print("4. Check URL (VirusTotal)")
        print("5. Check File Hash (VirusTotal)")
        print("6. Scan Network (Nmap)")
        print("7. Send Daily Summary")
        print("8. Exit")
        print("="*50)
        
        choice = input("\nSelect option (1-8): ").strip()
        
        if choice == "1":
            title = input("Incident title: ")
            incident_type = input("Type (phishing/malware/brute_force/data_leak/network_scan): ")
            severity = input("Severity (CRITICAL/HIGH/MEDIUM/LOW): ").upper()
            description = input("Description (optional): ")
            create_incident(title, incident_type, severity, description)
        
        elif choice == "2":
            status_filter = input("Filter by status (NEW/RESOLVED) or leave empty for all: ").strip().upper()
            status_filter = status_filter if status_filter else None
            list_incidents(status_filter)
        
        elif choice == "3":
            incident_id = int(input("Incident ID to resolve: "))
            actions = input("Actions taken (comma-separated): ").split(',')
            resolve_incident(incident_id, [a.strip() for a in actions])
        
        elif choice == "4":
            url = input("URL to check: ")
            result = check_url_virustotal(url)
            if result:
                print(f"\n📊 VirusTotal Result:\n{json.dumps(result, indent=2)}")
        
        elif choice == "5":
            file_hash = input("File hash to check (MD5/SHA256): ")
            result = check_file_hash_virustotal(file_hash)
            if result:
                print(f"\n📊 VirusTotal Result:\n{json.dumps(result, indent=2)}")
        
        elif choice == "6":
            target = input("Target host/network to scan: ")
            scan_type = input("Scan type (basic/quick/aggressive/stealth/comprehensive): ").lower()
            scan_type = scan_type if scan_type in ['basic', 'quick', 'aggressive', 'stealth', 'comprehensive'] else 'basic'
            scan_data = perform_nmap_scan(target, scan_type)
            if scan_data:
                analyze_nmap_results(scan_data)
        
        elif choice == "7":
            recipients = input("Email recipients (comma-separated, or leave empty for configured email): ").split(',')
            recipients = [r.strip() for r in recipients if r.strip()]
            send_daily_summary(recipients if recipients else None)
        
        elif choice == "8":
            print("\n👋 Exiting SOAR system. Goodbye!")
            break
        
        else:
            print("\n❌ Invalid option. Please try again.")


if __name__ == "__main__":
    print("\n🚀 Starting SOAR System v4.0...")
    main_menu()
