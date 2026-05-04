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
from flask import Flask
from database import db, Incident, Comment, User

# Create Flask app for database context
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///soar.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

# ============================================
# LOAD ENVIRONMENT VARIABLES
# ============================================

load_dotenv()

SLACK_WEBHOOK = os.getenv('SLACK_WEBHOOK_URL')
VT_API_KEY = os.getenv('VT_API_KEY')
EMAIL_HOST = os.getenv('EMAIL_HOST')
EMAIL_PORT = int(os.getenv('EMAIL_PORT', 587))
EMAIL_USER = os.getenv('EMAIL_USER')
EMAIL_PASS = os.getenv('EMAIL_PASS')

print("\n🔍 Checking configuration...")

print("   ✅ Slack configured" if SLACK_WEBHOOK else "   ⚠️ Slack NOT configured")
print("   ✅ VirusTotal configured" if VT_API_KEY else "   ⚠️ VirusTotal NOT configured")
print("   ✅ Email configured" if all([EMAIL_HOST, EMAIL_PORT, EMAIL_USER, EMAIL_PASS]) else "   ⚠️ Email NOT configured")

# ============================================
# GLOBAL VARIABLES
# ============================================

scan_results = []

# ============================================
# SLACK
# ============================================

def send_slack_alert(incident, message_type="created"):
    if not SLACK_WEBHOOK:
        print("   ❌ Slack webhook not configured")
        return False

    # Handle both dict and model objects
    if isinstance(incident, dict):
        incident_id = incident.get('id')
        incident_title = incident.get('title')
    else:
        incident_id = incident['id']
        incident_title = incident['title']

    message = {
        "text": f"🚨 Incident #{incident_id}: {incident_title}",
    }

    try:
        response = requests.post(SLACK_WEBHOOK, json=message, timeout=10)
        if response.status_code == 200:
            print("   ✅ Slack alert sent")
            return True
        else:
            print(f"   ❌ Slack failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"   ❌ Slack error: {e}")
        return False

# ============================================
# EMAIL
# ============================================

def send_email_alert(incident):
    if not all([EMAIL_HOST, EMAIL_PORT, EMAIL_USER, EMAIL_PASS]):
        print("   ⚠️ Email not configured")
        return False

    try:
        # Handle both dict and model objects
        if isinstance(incident, dict):
            incident_id = incident.get('id')
            incident_title = incident.get('title')
            incident_severity = incident.get('severity')
            incident_type = incident.get('type')
            incident_status = incident.get('status')
            incident_created = incident.get('created_at')
        else:
            incident_id = incident['id']
            incident_title = incident['title']
            incident_severity = incident['severity']
            incident_type = incident['type']
            incident_status = incident['status']
            incident_created = incident['created_at']

        msg = MIMEMultipart()
        msg['From'] = EMAIL_USER
        msg['To'] = EMAIL_USER
        msg['Subject'] = f"🚨 Incident #{incident_id} - {incident_severity}"

        body = f"""
Incident ID: {incident_id}
Title: {incident_title}
Severity: {incident_severity}
Type: {incident_type}
Status: {incident_status}
Time: {incident_created}
"""
        msg.attach(MIMEText(body, 'plain'))

        with smtplib.SMTP(EMAIL_HOST, EMAIL_PORT) as server:
            server.starttls()
            server.login(EMAIL_USER, EMAIL_PASS)
            server.send_message(msg)

        print("   ✅ Email sent")
        return True
    except Exception as e:
        print(f"   ❌ Email error: {e}")
        return False

# ============================================
# VIRUSTOTAL
# ============================================

def check_url_virustotal(url):
    if not VT_API_KEY:
        print("   ⚠️ VirusTotal not configured")
        return

    try:
        client = vt.Client(VT_API_KEY)
        url_id = vt.url_id(url)
        obj = client.get_object(f"/urls/{url_id}")
        stats = obj.last_analysis_stats

        print("\n📊 Results:")
        print(f"Malicious: {stats.get('malicious', 0)}")
        print(f"Suspicious: {stats.get('suspicious', 0)}")

        client.close()
    except Exception as e:
        print(f"   ❌ VT error: {e}")

# ============================================
# NMAP
# ============================================

def perform_nmap_scan(target):
    print(f"\n🔍 Scanning {target}")

    try:
        nm = nmap.PortScanner()
        nm.scan(target, arguments='-F')

        for host in nm.all_hosts():
            print(f"\nHost: {host}")
            for proto in nm[host].all_protocols():
                ports = nm[host][proto].keys()
                for port in ports:
                    print(f"Port {port}: {nm[host][proto][port]['state']}")

        print("   ✅ Scan done")
    except Exception as e:
        print(f"   ❌ Nmap error: {e}")

# ============================================
# INCIDENT MANAGEMENT
# ============================================

def create_incident(title, incident_type, severity, description=""):
    with app.app_context():
        incident = Incident(
            title=title,
            type=incident_type,
            severity=severity,
            description=description,
            status='NEW'
        )
        db.session.add(incident)
        db.session.commit()

        print(f"\n✅ Incident #{incident.id} created")
        send_slack_alert(incident.to_dict())
        
        if severity in ["CRITICAL", "HIGH"]:
            send_email_alert(incident.to_dict())

def list_incidents():
    with app.app_context():
        incidents = Incident.query.all()
        print("\n📋 Incidents:")
        for i in incidents:
            print(f"#{i.id} {i.severity} - {i.title} ({i.status})")

def resolve_incident(iid):
    with app.app_context():
        incident = Incident.query.get(iid)
        if incident:
            incident.status = "RESOLVED"
            incident.resolved_at = datetime.utcnow()
            db.session.commit()
            print(f"✅ Incident #{iid} resolved")
            send_slack_alert(incident.to_dict(), "resolved")
            return
        print("❌ Not found")

# ============================================
# MENU
# ============================================

def main_menu():
    while True:
        print("\n==== SOAR MENU ====")
        print("1. Create Incident")
        print("2. List Incidents")
        print("3. Resolve Incident")
        print("4. Check URL (VT)")
        print("5. Scan Network")
        print("6. Exit")

        choice = input("Select: ")

        if choice == "1":
            create_incident(
                input("Title: "),
                input("Type: "),
                input("Severity: ").upper(),
                input("Description: ")
            )
        elif choice == "2":
            list_incidents()
        elif choice == "3":
            resolve_incident(int(input("ID: ")))
        elif choice == "4":
            check_url_virustotal(input("URL: "))
        elif choice == "5":
            perform_nmap_scan(input("Target: "))
        elif choice == "6":
            break

# ============================================
# START
# ============================================

if __name__ == "__main__":
    print("\n🚀 SOAR System Started")
    main_menu()