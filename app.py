from flask import Flask, render_template, request, redirect, session
from functools import wraps
from datetime import datetime

app = Flask(__name__)

# ============================================
# SECRET KEY (REQUIRED)
# ============================================
app.secret_key = "soar-secret-key-change-this"

# ============================================
# DEMO SOC ANALYST ACCOUNTS
# ============================================
USERS = {
    "analyst1": "password123",
    "admin": "admin123"
}

# ============================================
# IN-MEMORY STORAGE
# ============================================
incidents = []

# ============================================
# LOGIN REQUIRED DECORATOR
# ============================================
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapper

# ============================================
# LOGIN PAGE
# ============================================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username in USERS and USERS[username] == password:
            session["user"] = username
            return redirect("/")
        return "❌ Invalid credentials"

    return render_template("login.html")

# ============================================
# LOGOUT
# ============================================
@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/login")

# ============================================
# DASHBOARD
# ============================================
@app.route("/")
@login_required
def dashboard():
    stats = {
        'total': len(incidents),
        'critical': len([i for i in incidents if i['severity'] == 'CRITICAL']),
        'high': len([i for i in incidents if i['severity'] == 'HIGH']),
        'resolved': len([i for i in incidents if i['status'] == 'RESOLVED'])
    }
    return render_template("dashboard.html", incidents=incidents, user=session["user"], stats=stats)

# ============================================
# CREATE INCIDENT
# ============================================
@app.route("/create", methods=["POST"])
@login_required
def create():
    incident = {
        "id": len(incidents) + 1,
        "title": request.form["title"],
        "type": request.form["type"],
        "severity": request.form["severity"],
        "status": "NEW",
        "description": request.form.get("description", ""),
        "created_at": datetime.now(),
        "comments": []
    }

    incidents.append(incident)
    return redirect("/")

# ============================================
# RESOLVE INCIDENT
# ============================================
@app.route("/resolve/<int:iid>")
@login_required
def resolve(iid):
    for i in incidents:
        if i["id"] == iid:
            i["status"] = "RESOLVED"
    return redirect("/")

# ============================================
# VIEW INCIDENT
# ============================================
@app.route("/incident/<int:iid>")
@login_required
def view_incident(iid):
    incident = None
    for i in incidents:
        if i["id"] == iid:
            incident = i
            break
    
    if not incident:
        return redirect("/")
    
    return render_template("incident.html", incident=incident)

# ============================================
# ADD COMMENT
# ============================================
@app.route("/comment/<int:iid>", methods=["POST"])
@login_required
def add_comment(iid):
    for i in incidents:
        if i["id"] == iid:
            comment = {
                "user": session["user"],
                "text": request.form["text"],
                "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            i["comments"].append(comment)
            break
    return redirect(f"/incident/{iid}")

# ============================================
# RUN APP
# ============================================
if __name__ == "__main__":
    print("🚀 SOAR System Running...")
    app.run(debug=True)