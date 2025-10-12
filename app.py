from flask import Flask, request, session, redirect, url_for, render_template
import sqlite3

app = Flask(__name__)
app.secret_key = 'supersecretkey'  # For session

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
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        # Vulnerable SQLi
        conn = get_db()
        cursor = conn.execute(f"SELECT * FROM users WHERE username='{username}' AND password='{password}'")  # SQLi!
        user = cursor.fetchone()
        if user:
            session['user'] = username
            session['role'] = user['role']
            return redirect(url_for('tasks'))
        return render_template('login.html', error="Đăng nhập thất bại!")
    return render_template('login.html', error=None)

@app.route('/tasks', methods=['GET', 'POST'])
def tasks():
    if 'user' not in session: return redirect(url_for('login'))
    conn = get_db()
    if request.method == 'POST':
        title = request.form['title']  # No validation (XSS)
        description = request.form['description']
        # Vulnerable SQLi
        conn.execute(f"INSERT INTO tasks (user_id, title, description) VALUES (1, '{title}', '{description}')")
        conn.commit()
    tasks = conn.execute("SELECT * FROM tasks WHERE user_id=1").fetchall()
    return render_template('tasks.html', tasks=tasks, user=session['user'])

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000, ssl_context=('cert.pem', 'key.pem'))