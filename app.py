import sqlite3
import re
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, 
    url_for, session, flash, g
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'event_management_super_secret_key'
DATABASE = 'db.sqlite'

# ==========================================
# Database Helpers
# ==========================================
def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        
        # User Authentication Table (Teachers)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS user_auth (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        ''')
        
        # Teachers Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS teachers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                ph TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                event TEXT
            )
        ''')
        
        # Events Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                date TEXT NOT NULL,
                time TEXT NOT NULL,
                cordinator TEXT NOT NULL,
                venue TEXT NOT NULL,
                rules TEXT NOT NULL
            )
        ''')
        
        # Students Table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_name TEXT NOT NULL,
                usn TEXT UNIQUE NOT NULL,
                email TEXT NOT NULL,
                ph TEXT NOT NULL,
                event TEXT,
                registered_by_teacher INTEGER DEFAULT 0
            )
        ''')
        
        db.commit()

# ==========================================
# Helpers & Decorators
# ==========================================
def teacher_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'teacher_id' not in session:
            flash('Please log in as a teacher to access this section.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def validate_email(email):
    return re.match(r"[^@]+@[^@]+\.[^@]+", email)

def validate_phone(ph):
    return re.match(r"^\+?\d{10,12}$", ph)

# ==========================================
# General Routes
# ==========================================
@app.route('/')
def home():
    return render_template('home.html')

@app.route('/about/')
def about():
    return render_template('about.html')

@app.route('/contact/', methods=['GET', 'POST'])
def contact():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        subject = request.form.get('subject', '').strip()
        message = request.form.get('message', '').strip()

        if not name or not email or not message:
            flash('Please fill in all required fields.', 'danger')
            return redirect(url_for('contact'))

        if not validate_email(email):
            flash('Invalid email format.', 'danger')
            return redirect(url_for('contact'))

        flash('Thank you! Your enquiry has been sent successfully.', 'success')
        return redirect(url_for('contact'))

    return render_template('contact.html')

@app.route('/dashboard/')
def dashboard():
    db = get_db()
    
    # Convert sqlite3.Row objects to Python dicts to prevent template rendering errors
    events_raw = db.execute('SELECT * FROM events').fetchall()
    events = [dict(row) for row in events_raw]
    
    # Process enrollment aggregation for Chart.js
    event_counts_raw = db.execute('''
        SELECT event, COUNT(*) as total 
        FROM students 
        WHERE event IS NOT NULL AND event != '' 
        GROUP BY event
    ''').fetchall()
    
    event_labels = [row['event'] for row in event_counts_raw]
    event_totals = [int(row['total']) for row in event_counts_raw]
    
    total_students = db.execute('SELECT COUNT(*) as count FROM students').fetchone()['count']
    total_teachers = db.execute('SELECT COUNT(*) as count FROM teachers').fetchone()['count']
    total_events = len(events)
    
    return render_template(
        'dashboard.html', 
        events=events, 
        event_labels=event_labels,
        event_totals=event_totals,
        total_students=total_students,
        total_teachers=total_teachers,
        total_events=total_events
    )

# ==========================================
# Authentication Routes
# ==========================================
@app.route('/register/', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        
        if not name or not email or not password:
            flash('All fields are required.', 'warning')
            return redirect(url_for('register'))
            
        if not validate_email(email):
            flash('Invalid email address format.', 'danger')
            return redirect(url_for('register'))

        hashed_pw = generate_password_hash(password, method='scrypt')
        db = get_db()
        try:
            db.execute(
                'INSERT INTO user_auth (name, email, password) VALUES (?, ?, ?)',
                (name, email, hashed_pw)
            )
            db.execute(
                'INSERT INTO teachers (name, ph, email, event) VALUES (?, ?, ?, ?)',
                (name, '0000000000', email, 'Unassigned')
            )
            db.commit()
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Email already registered.', 'danger')
            
    return render_template('user_auth/register.html')

@app.route('/login/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        
        db = get_db()
        user = db.execute('SELECT * FROM user_auth WHERE email = ?', (email,)).fetchone()
        
        if user and check_password_hash(user['password'], password):
            session['teacher_id'] = user['id']
            session['teacher_name'] = user['name']
            session['teacher_email'] = user['email']
            flash('Welcome back, ' + user['name'] + '!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid credentials. Please try again.', 'danger')
            
    return render_template('user_auth/login.html')

@app.route('/logout/')
def logout():
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))

@app.route('/profile/')
@teacher_required
def profile():
    db = get_db()
    user = db.execute('SELECT * FROM user_auth WHERE id = ?', (session['teacher_id'],)).fetchone()
    return render_template('user_auth/profile.html', user=dict(user) if user else {})

@app.route('/edit_profile/', methods=['GET', 'POST'])
@teacher_required
def edit_profile():
    db = get_db()
    user = db.execute('SELECT * FROM user_auth WHERE id = ?', (session['teacher_id'],)).fetchone()
    
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        
        if not validate_email(email):
            flash('Invalid email address.', 'danger')
            return redirect(url_for('edit_profile'))

        db.execute('UPDATE user_auth SET name = ?, email = ? WHERE id = ?', (name, email, session['teacher_id']))
        db.execute('UPDATE teachers SET name = ?, email = ? WHERE email = ?', (name, email, user['email']))
        db.commit()
        session['teacher_name'] = name
        session['teacher_email'] = email
        flash('Profile updated successfully.', 'success')
        return redirect(url_for('profile'))
        
    return render_template('user_auth/edit_profile.html', user=dict(user) if user else {})

# ==========================================
# Events Module
# ==========================================
@app.route('/read_event/')
def read_event():
    db = get_db()
    events = [dict(row) for row in db.execute('SELECT * FROM events').fetchall()]
    return render_template('events/events_read.html', events=events)

@app.route('/add_event/', methods=['GET', 'POST'])
@teacher_required
def add_event():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        description = request.form.get('description', '').strip()
        date = request.form.get('date', '')
        time = request.form.get('time', '')
        cordinator = request.form.get('cordinator', '').strip()
        venue = request.form.get('venue', '').strip()
        rules = request.form.get('rules', '').strip()

        db = get_db()
        db.execute(
            'INSERT INTO events (name, description, date, time, cordinator, venue, rules) VALUES (?, ?, ?, ?, ?, ?, ?)',
            (name, description, date, time, cordinator, venue, rules)
        )
        db.commit()
        flash('Event created successfully!', 'success')
        return redirect(url_for('read_event'))
        
    return render_template('events/events_add.html')

@app.route('/edit_event/<int:id>/', methods=['GET', 'POST'])
@teacher_required
def edit_event(id):
    db = get_db()
    event = db.execute('SELECT * FROM events WHERE id = ?', (id,)).fetchone()
    
    if request.method == 'POST':
        db.execute('''
            UPDATE events 
            SET name=?, description=?, date=?, time=?, cordinator=?, venue=?, rules=? 
            WHERE id=?
        ''', (
            request.form.get('name', '').strip(),
            request.form.get('description', '').strip(),
            request.form.get('date', ''),
            request.form.get('time', ''),
            request.form.get('cordinator', '').strip(),
            request.form.get('venue', '').strip(),
            request.form.get('rules', '').strip(),
            id
        ))
        db.commit()
        flash('Event updated successfully.', 'success')
        return redirect(url_for('read_event'))
        
    return render_template('events/events_edit.html', event=dict(event) if event else {})

@app.route('/delete_event/<int:id>/', methods=['GET', 'POST'])
@teacher_required
def delete_event(id):
    db = get_db()
    event = db.execute('SELECT * FROM events WHERE id = ?', (id,)).fetchone()
    if request.method == 'POST':
        db.execute('DELETE FROM events WHERE id = ?', (id,))
        db.commit()
        flash('Event deleted.', 'info')
        return redirect(url_for('read_event'))
    return render_template('events/events_delete.html', event=dict(event) if event else {})

# ==========================================
# Teachers Module
# ==========================================
@app.route('/read_teachers/')
def read_teachers():
    db = get_db()
    teachers = [dict(row) for row in db.execute('SELECT * FROM teachers').fetchall()]
    return render_template('teachers/teachers_read.html', teachers=teachers)

@app.route('/add_teachers/', methods=['GET', 'POST'])
@teacher_required
def add_teachers():
    db = get_db()
    events = [dict(row) for row in db.execute('SELECT * FROM events').fetchall()]
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        ph = request.form.get('ph', '').strip()
        email = request.form.get('email', '').strip()
        event = request.form.get('event', 'General')

        if not validate_phone(ph):
            flash('Invalid phone number format.', 'danger')
            return redirect(url_for('add_teachers'))

        db.execute(
            'INSERT INTO teachers (name, ph, email, event) VALUES (?, ?, ?, ?)',
            (name, ph, email, event)
        )
        db.commit()
        flash('Teacher added successfully.', 'success')
        return redirect(url_for('read_teachers'))
    return render_template('teachers/teachers_add.html', events=events)

@app.route('/edit_teachers/<int:id>/', methods=['GET', 'POST'])
@teacher_required
def edit_teachers(id):
    db = get_db()
    teacher = db.execute('SELECT * FROM teachers WHERE id = ?', (id,)).fetchone()
    events = [dict(row) for row in db.execute('SELECT * FROM events').fetchall()]

    if request.method == 'POST':
        db.execute('UPDATE teachers SET name=?, ph=?, email=?, event=? WHERE id=?', (
            request.form.get('name', '').strip(),
            request.form.get('ph', '').strip(),
            request.form.get('email', '').strip(),
            request.form.get('event', ''),
            id
        ))
        db.commit()
        flash('Teacher record updated.', 'success')
        return redirect(url_for('read_teachers'))
    return render_template('teachers/teachers_edit.html', teacher=dict(teacher) if teacher else {}, events=events)

@app.route('/delete_teachers/<int:id>/', methods=['GET', 'POST'])
@teacher_required
def delete_teachers(id):
    db = get_db()
    teacher = db.execute('SELECT * FROM teachers WHERE id = ?', (id,)).fetchone()
    if request.method == 'POST':
        db.execute('DELETE FROM teachers WHERE id = ?', (id,))
        db.commit()
        flash('Teacher record deleted.', 'info')
        return redirect(url_for('read_teachers'))
    return render_template('teachers/teachers_delete.html', teacher=dict(teacher) if teacher else {})

# ==========================================
# Students Module & Registration
# ==========================================
@app.route('/read_students/')
def read_students():
    db = get_db()
    students = [dict(row) for row in db.execute('SELECT * FROM students').fetchall()]
    return render_template('students/students_read.html', students=students)

@app.route('/add_students/', methods=['GET', 'POST'])
def add_students():
    db = get_db()
    events = [dict(row) for row in db.execute('SELECT * FROM events').fetchall()]
    
    if request.method == 'POST':
        student_name = request.form.get('student_name', '').strip()
        usn = request.form.get('usn', '').strip().upper()
        email = request.form.get('email', '').strip()
        ph = request.form.get('ph', '').strip()
        selected_event = request.form.get('event', None)
        
        is_teacher = 1 if 'teacher_id' in session else 0

        try:
            db.execute('''
                INSERT INTO students (student_name, usn, email, ph, event, registered_by_teacher)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (student_name, usn, email, ph, selected_event, is_teacher))
            db.commit()
            flash('Student added successfully!', 'success')
            return redirect(url_for('read_students'))
        except sqlite3.IntegrityError:
            flash('USN already exists. Please update the existing record.', 'danger')

    return render_template('students/students_add.html', events=events)

@app.route('/edit_students/<int:id>/', methods=['GET', 'POST'])
def edit_students(id):
    db = get_db()
    student = db.execute('SELECT * FROM students WHERE id = ?', (id,)).fetchone()
    events = [dict(row) for row in db.execute('SELECT * FROM events').fetchall()]

    if request.method == 'POST':
        db.execute('''
            UPDATE students 
            SET student_name=?, usn=?, email=?, ph=?, event=? 
            WHERE id=?
        ''', (
            request.form.get('student_name', '').strip(),
            request.form.get('usn', '').strip().upper(),
            request.form.get('email', '').strip(),
            request.form.get('ph', '').strip(),
            request.form.get('event'),
            id
        ))
        db.commit()
        flash('Student details updated successfully.', 'success')
        return redirect(url_for('read_students'))
    return render_template('students/students_edit.html', student=dict(student) if student else {}, events=events)

@app.route('/delete_students/<int:id>/', methods=['GET', 'POST'])
@teacher_required
def delete_students(id):
    db = get_db()
    student = db.execute('SELECT * FROM students WHERE id = ?', (id,)).fetchone()
    if request.method == 'POST':
        db.execute('DELETE FROM students WHERE id = ?', (id,))
        db.commit()
        flash('Student record removed.', 'info')
        return redirect(url_for('read_students'))
    return render_template('students/students_delete.html', student=dict(student) if student else {})

@app.route('/event_register/', methods=['GET', 'POST'])
def event_registration():
    db = get_db()
    events = [dict(row) for row in db.execute('SELECT * FROM events').fetchall()]

    if request.method == 'POST':
        usn = request.form.get('usn', '').strip().upper()
        selected_event = request.form.get('event')

        student = db.execute('SELECT * FROM students WHERE usn = ?', (usn,)).fetchone()

        if not student:
            flash('USN not found. A teacher must register your profile before event enrolment.', 'warning')
            return redirect(url_for('event_registration'))

        if student['registered_by_teacher'] == 0 and 'teacher_id' not in session:
            flash('Student profile must be verified/registered by a teacher first.', 'danger')
            return redirect(url_for('event_registration'))

        db.execute('UPDATE students SET event = ? WHERE id = ?', (selected_event, student['id']))
        db.commit()
        flash(f'Successfully enrolled in {selected_event}!', 'success')
        return redirect(url_for('dashboard'))

    return render_template('event_registration.html', events=events)

# ==========================================
# Main Application Entry Point
# ==========================================
if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)