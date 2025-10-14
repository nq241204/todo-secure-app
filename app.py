from flask import Flask, request, session, redirect, url_for, render_template, flash
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, TextAreaField, ValidationError
from wtforms.validators import DataRequired, Length, EqualTo
import sqlite3
import bcrypt
import re
import logging

# Cấu hình logging
logging.basicConfig(level=logging.INFO, filename='app.log')
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = 'supersecretkey'
csrf = CSRFProtect(app)

# Forms
class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=20)])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])

class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=3, max=20)])
    email = StringField('Email', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])

    def validate_username(self, username):
        conn = get_db()
        cursor = conn.execute("SELECT id FROM users WHERE username = ?", (username.data,))
        if cursor.fetchone():
            raise ValidationError('Username already exists.')

class TaskForm(FlaskForm):
    title = StringField('Title', validators=[DataRequired(), Length(max=100)])
    description = TextAreaField('Description', validators=[Length(max=500)])

# Hàm kiểm tra input (WAF mô phỏng)
def check_input(data):
    sql_patterns = r"(' OR 1=1 --|union select|drop table)"
    xss_patterns = r"<script>.*</script>"
    if re.search(sql_patterns, data) or re.search(xss_patterns, data):
        logger.info(f"Blocked suspicious input: {data}")
        return False
    return True

def get_db():
    conn = sqlite3.connect('todo.db')
    conn.row_factory = sqlite3.Row
    return conn

# Khởi tạo database
def init_db():
    with get_db() as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT DEFAULT 'user')''')
        conn.execute('''CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            title TEXT NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
        # Thêm users mặc định nếu chưa có
        cursor = conn.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:
            conn.execute("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)", 
                        ('test', 'test@example.com', bcrypt.hashpw('test123'.encode('utf-8'), bcrypt.gensalt()), 'user'))
            conn.execute("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)", 
                        ('admin', 'admin@example.com', bcrypt.hashpw('admin123'.encode('utf-8'), bcrypt.gensalt()), 'admin'))
        conn.commit()

init_db()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        if not check_input(form.username.data) or not check_input(form.email.data) or not check_input(form.password.data):
            flash('Input contains suspicious content!', 'error')
            return render_template('register.html', form=form)
        try:
            hashed_password = bcrypt.hashpw(form.password.data.encode('utf-8'), bcrypt.gensalt())
            conn = get_db()
            conn.execute("INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)", 
                        (form.username.data, form.email.data, hashed_password, 'user'))
            conn.commit()
            conn.close()
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash('Username or email already exists!', 'error')
            return render_template('register.html', form=form)
    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        if not check_input(form.username.data):
            flash('Input contains suspicious content!', 'error')
            return render_template('login.html', form=form)
        username = form.username.data
        password = form.password.data.encode('utf-8')
        conn = get_db()
        cursor = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        if user and bcrypt.checkpw(password, user['password']):
            session['user'] = username
            session['role'] = user['role']
            flash('Login successful!', 'success')
            return redirect(url_for('tasks'))
        flash('Invalid username or password!', 'error')
        return render_template('login.html', form=form)
    return render_template('login.html', form=form)

@app.route('/tasks', methods=['GET', 'POST'])
def tasks():
    if 'user' not in session:
        return redirect(url_for('login'))
    form = TaskForm()
    conn = get_db()
    if form.validate_on_submit():
        if not check_input(form.title.data) or not check_input(form.description.data):
            flash('Input contains suspicious content!', 'error')
            return render_template('tasks.html', form=form, tasks=tasks, user=session['user'])
        title = form.title.data
        description = form.description.data
        conn.execute("INSERT INTO tasks (user_id, title, description) VALUES (?, ?, ?)", (1, title, description))
        conn.commit()
        flash('Task added successfully!', 'success')
    tasks = conn.execute("SELECT * FROM tasks WHERE user_id=1 ORDER BY created_at DESC").fetchall()
    return render_template('tasks.html', form=form, tasks=tasks, user=session['user'])

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully!', 'success')
    return redirect(url_for('login'))

if __name__ == '__main__':
    import os
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=True, host='0.0.0.0', port=port)