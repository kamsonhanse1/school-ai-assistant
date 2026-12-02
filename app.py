import os, sqlite3, json, csv, io
from datetime import date, datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, abort
from werkzeug.security import generate_password_hash, check_password_hash

APP_DIR=os.path.dirname(os.path.abspath(__file__))
DB_PATH=os.path.join(APP_DIR,"school.db")
app=Flask(__name__)
app.secret_key=os.environ.get("SCHOOL_SECRET_KEY","change-this-development-secret-before-deployment")

@app.context_processor
def inject_modules():
    return dict(modules=MODULES)
MODULES={
 "teachers":{"title":"Teacher Management","fields":["staff_id","name","subject","phone","email","status"]},
 "students":{"title":"Student Management","fields":["admission_no","name","class_name","section","guardian_name","guardian_phone","status"]},
 "student-attendance":{"title":"Student Attendance","fields":["student_id","student_name","class_name","attendance_date","status","remarks"]},
 "leave":{"title":"Leave Applications","fields":["staff_id","teacher_name","from_date","to_date","leave_type","reason","approval_status"]},
 "timetable":{"title":"Timetable","fields":["class_name","day","period","start_time","end_time","subject","teacher_name"]},
 "lessons":{"title":"Lesson Plans","fields":["class_name","subject","topic","objective","explanation","activities","homework","lesson_date"]},
 "exams":{"title":"Examinations & Marks","fields":["exam_name","class_name","subject","student_id","student_name","marks_obtained","maximum_marks","remarks"]},
 "homework":{"title":"Homework & Worksheets","fields":["class_name","subject","topic","instructions","due_date"]},
 "notices":{"title":"School Notices","fields":["title","notice_date","audience","message"]},
 "fees":{"title":"Fee Records","fields":["student_id","student_name","receipt_no","amount","payment_date","payment_mode","remarks"]},
 "reports":{"title":"School Reports","fields":["report_title","report_date","description"]}
}
ADMIN_ONLY={"teachers","students","student-attendance","leave","timetable","exams","fees","reports"}
TEACHER_ALLOWED={"student-attendance","leave","timetable","lessons","exams","homework","notices"}

def db():
    con=sqlite3.connect(DB_PATH)
    con.row_factory=sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','teacher')),
          display_name TEXT NOT NULL, staff_id TEXT UNIQUE, active INTEGER DEFAULT 1)""")
        con.execute("""CREATE TABLE IF NOT EXISTS teacher_attendance(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          staff_id TEXT NOT NULL, teacher_name TEXT NOT NULL, attendance_date TEXT NOT NULL,
          status TEXT NOT NULL, submitted_at TEXT NOT NULL,
          UNIQUE(user_id,attendance_date), FOREIGN KEY(user_id) REFERENCES users(id))""")
        con.execute("""CREATE TABLE IF NOT EXISTS records(
          id INTEGER PRIMARY KEY AUTOINCREMENT, module TEXT NOT NULL,
          data TEXT NOT NULL, created_by INTEGER, created_at TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT,
          detail TEXT, created_at TEXT NOT NULL)""")
        count=con.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
        if count==0:
            con.execute("INSERT INTO users(username,password_hash,role,display_name) VALUES(?,?,?,?)",
                ("admin",generate_password_hash("ChangeMe123!"),"admin","School Administrator"))
            con.execute("INSERT INTO users(username,password_hash,role,display_name,staff_id) VALUES(?,?,?,?,?)",
                ("teacher1",generate_password_hash("Teacher123!"),"teacher","Demo Teacher","T001"))

def login_required(f):
    @wraps(f)
    def wrapped(*args,**kwargs):
        if not session.get("user_id"): return redirect(url_for("login"))
        return f(*args,**kwargs)
    return wrapped

def admin_required(f):
    @wraps(f)
    def wrapped(*args,**kwargs):
        if session.get("role")!="admin": abort(403)
        return f(*args,**kwargs)
    return wrapped

def log(action,detail=""):
    with db() as con:
        con.execute("INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)",
          (session.get("user_id"),action,detail,datetime.now().isoformat(timespec="seconds")))

@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))

@app.route("/login",methods=["GET","POST"])
def login():
    if request.method=="POST":
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        with db() as con:
            user=con.execute("SELECT * FROM users WHERE username=? AND active=1",(username,)).fetchone()
        if user and check_password_hash(user["password_hash"],password):
            session.clear()
            session.update(user_id=user["id"],username=user["username"],role=user["role"],
                           display_name=user["display_name"],staff_id=user["staff_id"])
            log("login","Successful login")
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.","error")
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    log("logout")
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    with db() as con:
        staff=con.execute("SELECT COUNT(*) n FROM users WHERE role='teacher' AND active=1").fetchone()["n"]
        students=con.execute("SELECT COUNT(*) n FROM records WHERE module='students'").fetchone()["n"]
        today=con.execute("SELECT COUNT(*) n FROM teacher_attendance WHERE attendance_date=?",(date.today().isoformat(),)).fetchone()["n"]
        notices=con.execute("SELECT COUNT(*) n FROM records WHERE module='notices'").fetchone()["n"]
    return render_template("dashboard.html",staff=staff,students=students,today=today,notices=notices,modules=MODULES)

@app.route("/teacher-attendance",methods=["GET","POST"])
@login_required
def teacher_attendance():
    if request.method=="POST":
        if session["role"]!="teacher":
            flash("Only teacher accounts can submit their own attendance here.","error")
            return redirect(url_for("teacher_attendance"))
        day=request.form.get("attendance_date","")
        status=request.form.get("status","")
        allowed={"Present","Absent","Casual Leave","Medical Leave","On Duty","Late Arrival"}
        if day!=date.today().isoformat():
            flash("For this prototype, teachers can submit attendance only for today's date.","error")
        elif status not in allowed:
            flash("Please select a valid attendance status.","error")
        else:
            try:
                with db() as con:
                    con.execute("""INSERT INTO teacher_attendance
                    (user_id,staff_id,teacher_name,attendance_date,status,submitted_at)
                    VALUES(?,?,?,?,?,?)""",
                    (session["user_id"],session.get("staff_id") or "",session["display_name"],
                     day,status,datetime.now().isoformat(timespec="seconds")))
                log("teacher_attendance",f"{day}: {status}")
                flash("Attendance submitted successfully.","success")
            except sqlite3.IntegrityError:
                flash("You have already submitted attendance for today. Contact the administrator for corrections.","error")
        return redirect(url_for("teacher_attendance"))
    with db() as con:
        if session["role"]=="admin":
            rows=con.execute("SELECT * FROM teacher_attendance ORDER BY attendance_date DESC,teacher_name").fetchall()
        else:
            rows=con.execute("SELECT * FROM teacher_attendance WHERE user_id=? ORDER BY attendance_date DESC",
                             (session["user_id"],)).fetchall()
        own=con.execute("SELECT * FROM teacher_attendance WHERE user_id=? AND attendance_date=?",
                        (session["user_id"],date.today().isoformat())).fetchone()
    return render_template("attendance.html",rows=rows,own=own,today=date.today().isoformat())

@app.route("/modules/<module>",methods=["GET","POST"])
@login_required
def module_page(module):
    if module not in MODULES: abort(404)
    if session["role"]=="teacher" and module not in TEACHER_ALLOWED: abort(403)
    cfg=MODULES[module]
    if request.method=="POST":
        payload={field:request.form.get(field,"").strip() for field in cfg["fields"]}
        if not any(payload.values()):
            flash("Enter at least one value.","error")
        else:
            with db() as con:
                con.execute("INSERT INTO records(module,data,created_by,created_at) VALUES(?,?,?,?)",
                  (module,json.dumps(payload),session["user_id"],datetime.now().isoformat(timespec="seconds")))
            log("create_record",module)
            flash("Record saved.","success")
        return redirect(url_for("module_page",module=module))
    with db() as con:
        rows=con.execute("SELECT * FROM records WHERE module=? ORDER BY id DESC",(module,)).fetchall()
    records=[{"id":r["id"],"created_at":r["created_at"],**json.loads(r["data"])} for r in rows]
    return render_template("module.html",module=module,cfg=cfg,records=records)

@app.route("/records/<int:record_id>/delete",methods=["POST"])
@login_required
@admin_required
def delete_record(record_id):
    with db() as con:
        row=con.execute("SELECT module FROM records WHERE id=?",(record_id,)).fetchone()
        if not row: abort(404)
        con.execute("DELETE FROM records WHERE id=?",(record_id,))
    log("delete_record",str(record_id))
    flash("Record deleted.","success")
    return redirect(url_for("module_page",module=row["module"]))

@app.route("/admin/users",methods=["GET","POST"])
@login_required
@admin_required
def users():
    if request.method=="POST":
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        name=request.form.get("display_name","").strip()
        staff_id=request.form.get("staff_id","").strip()
        role=request.form.get("role","teacher")
        if not username or len(password)<10 or not name or role not in {"admin","teacher"}:
            flash("Provide username, name, valid role and a password of at least 10 characters.","error")
        else:
            try:
                with db() as con:
                    con.execute("INSERT INTO users(username,password_hash,role,display_name,staff_id) VALUES(?,?,?,?,?)",
                      (username,generate_password_hash(password),role,name,staff_id or None))
                log("create_user",username)
                flash("User account created.","success")
            except sqlite3.IntegrityError:
                flash("Username or staff ID already exists.","error")
        return redirect(url_for("users"))
    with db() as con:
        rows=con.execute("SELECT id,username,role,display_name,staff_id,active FROM users ORDER BY id").fetchall()
    return render_template("users.html",users=rows)

@app.route("/export/teacher-attendance.csv")
@login_required
@admin_required
def export_attendance():
    with db() as con:
        rows=con.execute("SELECT teacher_name,staff_id,attendance_date,status,submitted_at FROM teacher_attendance ORDER BY attendance_date DESC").fetchall()
    output=io.StringIO()
    writer=csv.writer(output)
    writer.writerow(["Teacher Name","Staff ID","Date","Status","Submitted At"])
    writer.writerows([tuple(r) for r in rows])
    mem=io.BytesIO(output.getvalue().encode("utf-8-sig"))
    return send_file(mem,mimetype="text/csv",as_attachment=True,download_name="teacher_attendance.csv")

@app.errorhandler(403)
def forbidden(e): return render_template("error.html",code=403,message="You do not have permission to access this page."),403
@app.errorhandler(404)
def not_found(e): return render_template("error.html",code=404,message="Page not found."),404

init_db()
if __name__=="__main__":
    import os
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
