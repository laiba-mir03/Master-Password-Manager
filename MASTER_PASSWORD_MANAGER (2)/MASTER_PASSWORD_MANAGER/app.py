from flask import Flask, render_template, request, redirect, session, url_for
from flask_sqlalchemy import SQLAlchemy
from cryptography.fernet import Fernet
import os

app = Flask(__name__)
app.secret_key = 'supersecretkey'  # used by Flask for session encryption

#  Database config
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///vault.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

#  Init DB
db = SQLAlchemy(app)

#  Generate/load encryption key
if not os.path.exists("key.key"):
    with open("key.key", "wb") as f:
        f.write(Fernet.generate_key())

with open("key.key", "rb") as f:
    key = f.read()

cipher = Fernet(key)

#  DB Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150))
    email = db.Column(db.String(150), unique=True)
    password = db.Column(db.LargeBinary)

class Vault(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    site = db.Column(db.String(150))
    username = db.Column(db.String(150))
    password = db.Column(db.LargeBinary)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))

#  Home redirects to login
@app.route('/')
def home():
    return redirect('/login')

#  Login route
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip()
        password = request.form['password'].strip()
        user = User.query.filter_by(email=email).first()

        if user:
            try:
                decrypted_pw = cipher.decrypt(user.password).decode().strip()
                print("🔐 Decrypted password:", decrypted_pw)
                print("🧑 Entered password:", password)

                if decrypted_pw == password:
                    session['user_id'] = user.id
                    return redirect('/dashboard')
                else:
                    return "❌ Incorrect password"
            except Exception as e:
                print("❌ Password decryption failed:", e)
                return "❌ Password decryption failed."
        return "❌ Email not registered."

    return render_template('login.html')

#  Signup route
@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        name = request.form['name'].strip()
        email = request.form['email'].strip()
        raw_pw = request.form['password'].strip().encode()
        encrypted_pw = cipher.encrypt(raw_pw)

        if User.query.filter_by(email=email).first():
            return "❌ Email already exists."

        new_user = User(name=name, email=email, password=encrypted_pw)
        db.session.add(new_user)
        db.session.commit()
        return redirect('/login')

    return render_template('signup.html')

#  Dashboard route
@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    if 'user_id' not in session:
        return redirect('/login')

    if request.method == 'POST':
        site = request.form['site'].strip()
        username = request.form['username'].strip()
        password = cipher.encrypt(request.form['password'].strip().encode())
        new_entry = Vault(site=site, username=username, password=password, user_id=session['user_id'])
        db.session.add(new_entry)
        db.session.commit()

    records = Vault.query.filter_by(user_id=session['user_id']).all()
    for r in records:
        try:
            r.password = cipher.decrypt(r.password).decode()
        except Exception as e:
            r.password = "❌ Cannot decrypt"
            print(f"❌ Failed to decrypt entry {r.id}: {e}")
    return render_template('dashboard.html', records=records)

#  Logout
@app.route('/logout')
def logout():
    session.pop('user_id', None)
    return redirect('/login')

# Edit route
@app.route('/edit', methods=['POST'])
def edit():
    if 'user_id' not in session:
        return redirect('/login')
    
    record = Vault.query.get(request.form['id'])
    if record and record.user_id == session['user_id']:
        record.site = request.form['site'].strip()
        record.username = request.form['username'].strip()
        record.password = cipher.encrypt(request.form['password'].strip().encode())
        db.session.commit()
    return redirect('/dashboard')

#  Delete route
@app.route('/delete', methods=['POST'])
def delete():
    if 'user_id' not in session:
        return redirect('/login')

    record = Vault.query.get(request.form['id'])
    if record and record.user_id == session['user_id']:
        db.session.delete(record)
        db.session.commit()
    return redirect('/dashboard')

#  Main entry
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
