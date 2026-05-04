# SOAR - Security Orchestration, Automation & Response Platform

Live Demo: https://soar-ofp3.onrender.com  
GitHub: https://github.com/ni9216/soar  

A lightweight SOC simulation platform built with Flask that automates security incident management, enables real-time monitoring, and demonstrates modern Security Operations Center (SOC) workflows.

---

##  What This Project Does

This SOAR system simulates real SOC operations by enabling:

- Incident creation and tracking  
- Role-based access control (Admin / Analyst)  
- Real-time security alerts using WebSockets  
- Incident classification based on risk signals  
- Centralized SOC dashboard for monitoring  

---

##  Key Features

-  Secure login system with role-based access  
-  Incident lifecycle management (NEW → RESOLVED)  
-  Real-time incident notifications (WebSockets)  
-  Rule-based AI-ready incident classification (LOW → CRITICAL)  
-  User management for SOC analysts and admins  
-  Dashboard with filters and incident statistics  

---

##  Tech Stack

- Python (Flask)  
- Flask-SocketIO  
- SQLAlchemy ORM  
- SQLite (development) / PostgreSQL (production-ready)  
- Gunicorn + Eventlet  
- HTML / Jinja2 templates  

---

##  Deployment

Deployed on:

 :contentReference[oaicite:0]{index=0}  

---

## Default Credentials (Demo Only)

**Admin**
- username: admin  
- password: admin123  

**Analyst**
- username: analyst1  
- password: password123  

---

## 👨‍💻 Author

Nicholas Opiyo  
Cybersecurity & SOC Automation Engineer  
GitHub: https://github.com/ni9216  
Nairobi, Kenya 🇰🇪
