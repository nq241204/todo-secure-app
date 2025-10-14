from flask import Flask, request, session, redirect, url_for, render_template
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, TextAreaField
import sqlite3
import bcrypt
import re  # Sử dụng regex để mô phỏng WAF
import logging

# Cấu hình logging
logging.basicConfig(level=logging.INFO, filename='app.log')
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = 'supersecretkey'  # Must be secure in production
csrf = CSRFProtect(app)  # Enable CSRF protection

# Define forms with CSRF
class LoginForm(FlaskForm):
    username = StringField('Username')
    password = PasswordField('Password')

class TaskForm(FlaskForm):
    title = StringField('Title')
    description = TextAreaField('Description')

# Hàm kiểm tra input (mô phỏng WAF)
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

# Hash password khi tạo hoặc cập nhật users
def init_db():
    with get_db() as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT)''')
        conn.execute('''CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            title TEXT,
            description TEXT)''')
        cursor = conn.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:  # Nếu chưa có user
            conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                        ('test', bcrypt.hashpw('test123'.encode('utf-8'), bcrypt.gensalt()), 'user'))
            conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", 
                        ('admin', bcrypt.hashpw('admin123'.encode('utf-8'), bcrypt.gensalt()), 'admin'))
        else:
            cursor = conn.execute("SELECT username, password FROM users")
            users = cursor.fetchall()
            for user in users:
                password_str = user['password'].decode('utf-8') if isinstance(user['password'], bytes) else user['password']
                if not password_str.startswith('$2b$'):  # Nếu chưa hash
                    hashed = bcrypt.hashpw(user['password'].encode('utf-8'), bcrypt.gensalt())
                    conn.execute("UPDATE users SET password = ? WHERE username = ?", (hashed, user['username']))
        conn.commit()

init_db()

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():  # CSRF checked here
        username = form.username.data
        password = form.password.data.encode('utf-8')  # Đảm bảo password từ form là bytes
        # Kiểm tra input bằng WAF mô phỏng
        if not check_input(username) or not check_input(password.decode('utf-8')):
            return "Request blocked by WAF! Suspicious input detected.", 403
        conn = get_db()
        cursor = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        if user and bcrypt.checkpw(password, user['password']):  # Sử dụng user['password'] trực tiếp (bytes)
            session['user'] = username
            session['role'] = user['role']
            return redirect(url_for('tasks'))
        return render_template('login.html', form=form, error="Đăng nhập thất bại!")
    return render_template('login.html', form=form, error=None)

@app.route('/tasks', methods=['GET', 'POST'])
def tasks():
    if 'user' not in session:
        return redirect(url_for('login'))
    form = TaskForm()
    conn = get_db()
    if form.validate_on_submit():  # CSRF checked here
        title = form.title.data
        description = form.description.data
        # Kiểm tra input bằng WAF mô phỏng
        if not check_input(title) or not check_input(description):
            return "Request blocked by WAF! Suspicious input detected.", 403
        conn.execute("INSERT INTO tasks (user_id, title, description) VALUES (?, ?, ?)", (1, title, description))
        conn.commit()
    tasks = conn.execute("SELECT * FROM tasks WHERE user_id=1").fetchall()
    return render_template('tasks.html', form=form, tasks=tasks, user=session['user'])

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    import os
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=True, host='0.0.0.0', port=port)