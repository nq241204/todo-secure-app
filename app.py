from flask import Flask, request, session, redirect, url_for, render_template
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField, TextAreaField
import sqlite3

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

def get_db():
    conn = sqlite3.connect('todo.db')
    conn.row_factory = sqlite3.Row
    return conn

# Create DB and tables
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
    conn.execute("INSERT OR IGNORE INTO users (username, password, role) VALUES ('test', 'test123', 'user'), ('admin', 'admin123', 'admin')")

@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():  # CSRF checked here
        username = form.username.data
        password = form.password.data
        conn = get_db()
        cursor = conn.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))
        user = cursor.fetchone()
        if user:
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
        conn.execute("INSERT INTO tasks (user_id, title, description) VALUES (?, ?, ?)", (1, title, description))
        conn.commit()
    tasks = conn.execute("SELECT * FROM tasks WHERE user_id=1").fetchall()
    return render_template('tasks.html', form=form, tasks=tasks, user=session['user'])

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

import os
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(debug=True, host='0.0.0.0', port=port)