from flask import Flask, render_template, request, redirect, session
from functools import wraps
from datetime import datetime
from database import db, User, Incident, Comment

app = Flask(__name__)

# ============================================
# DATABASE CONFIGURATION
# ============================================
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///soar.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db.init_app(app)

# ============================================
# SECRET KEY (REQUIRED)
# ============================================
app.secret_key = "soar-secret-key-change-this"

# ============================================
# DECORATORS
# ============================================
def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        user = User.query.get(session["user_id"])
        if not user or user.role != "admin":
            return "❌ Admin access required", 403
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

        user = User.query.filter_by(username=username).first()
        
        if user and user.password == password:
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role
            return redirect("/")
        return "❌ Invalid credentials"

    return render_template("login.html")

# ============================================
# LOGOUT
# ============================================
@app.route("/logout")
def logout():
    session.pop("user_id", None)
    session.pop("username", None)
    session.pop("role", None)
    return redirect("/login")

# ============================================
# DASHBOARD
# ============================================
@app.route("/")
@login_required
def dashboard():
    # Get filter parameters
    severity_filter = request.args.get('severity', '')
    status_filter = request.args.get('status', '')
    type_filter = request.args.get('type', '')
    assigned_filter = request.args.get('assigned', '')
    
    # Build query
    query = Incident.query
    
    if severity_filter:
        query = query.filter_by(severity=severity_filter)
    if status_filter:
        query = query.filter_by(status=status_filter)
    if type_filter:
        query = query.filter_by(type=type_filter)
    if assigned_filter:
        query = query.filter_by(assigned_to=int(assigned_filter) if assigned_filter.isdigit() else None)
    
    incidents = query.all()
    
    stats = {
        'total': len(incidents),
        'critical': len([i for i in incidents if i.severity == 'CRITICAL']),
        'high': len([i for i in incidents if i.severity == 'HIGH']),
        'resolved': len([i for i in incidents if i.status == 'RESOLVED'])
    }
    
    # Get all users for assignment dropdown
    users = User.query.all()
    
    return render_template("dashboard.html", incidents=incidents, user=session["username"], 
                         role=session["role"], stats=stats, users=users,
                         filters={'severity': severity_filter, 'status': status_filter, 
                                 'type': type_filter, 'assigned': assigned_filter})

# ============================================
# CREATE INCIDENT
# ============================================
@app.route("/create", methods=["POST"])
@login_required
def create():
    assigned_to = request.form.get("assigned_to")
    incident = Incident(
        title=request.form["title"],
        type=request.form["type"],
        severity=request.form["severity"],
        status="NEW",
        description=request.form.get("description", ""),
        assigned_to=int(assigned_to) if assigned_to and assigned_to.isdigit() else None
    )
    
    db.session.add(incident)
    db.session.commit()
    return redirect("/")

# ============================================
# RESOLVE INCIDENT
# ============================================
@app.route("/resolve/<int:iid>")
@login_required
def resolve(iid):
    incident = Incident.query.get(iid)
    if incident:
        incident.status = "RESOLVED"
        incident.resolved_at = datetime.utcnow()
        db.session.commit()
    return redirect("/")

# ============================================
# ASSIGN INCIDENT
# ============================================
@app.route("/assign/<int:iid>", methods=["POST"])
@login_required
def assign(iid):
    incident = Incident.query.get(iid)
    if incident:
        assigned_to = request.form.get("assigned_to")
        incident.assigned_to = int(assigned_to) if assigned_to and assigned_to.isdigit() else None
        db.session.commit()
    return redirect(f"/incident/{iid}")

# ============================================
# VIEW INCIDENT
# ============================================
@app.route("/incident/<int:iid>")
@login_required
def view_incident(iid):
    incident = Incident.query.get(iid)
    
    if not incident:
        return redirect("/")
    
    users = User.query.all()
    return render_template("incident.html", incident=incident, users=users)

# ============================================
# ADD COMMENT
# ============================================
@app.route("/comment/<int:iid>", methods=["POST"])
@login_required
def add_comment(iid):
    incident = Incident.query.get(iid)
    if incident:
        comment = Comment(
            incident_id=iid,
            user=session["username"],
            text=request.form["text"]
        )
        db.session.add(comment)
        db.session.commit()
    return redirect(f"/incident/{iid}")

# ============================================
# USER MANAGEMENT (ADMIN ONLY)
# ============================================
@app.route("/users")
@admin_required
def users():
    all_users = User.query.all()
    return render_template("users.html", users=all_users)

@app.route("/user/create", methods=["GET", "POST"])
@admin_required
def create_user():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        role = request.form.get("role", "analyst")
        
        # Check if user exists
        if User.query.filter_by(username=username).first():
            return "❌ User already exists"
        
        user = User(username=username, password=password, role=role)
        db.session.add(user)
        db.session.commit()
        return redirect("/users")
    
    return render_template("create_user.html")

@app.route("/user/edit/<int:uid>", methods=["GET", "POST"])
@admin_required
def edit_user(uid):
    user = User.query.get(uid)
    if not user:
        return redirect("/users")
    
    if request.method == "POST":
        user.role = request.form.get("role", user.role)
        if request.form.get("password"):
            user.password = request.form["password"]
        db.session.commit()
        return redirect("/users")
    
    return render_template("edit_user.html", user=user)

@app.route("/user/delete/<int:uid>")
@admin_required
def delete_user(uid):
    user = User.query.get(uid)
    if user:
        db.session.delete(user)
        db.session.commit()
    return redirect("/users")

# ============================================
# RUN APP
# ============================================
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        
        # Create default users if they don't exist
        if not User.query.filter_by(username="analyst1").first():
            db.session.add(User(username="analyst1", password="password123", role="analyst"))
        if not User.query.filter_by(username="admin").first():
            db.session.add(User(username="admin", password="admin123", role="admin"))
        db.session.commit()
    
    print("🚀 SOAR System Running...")
    app.run(debug=True)