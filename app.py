ALLOWED_EXTENSIONS = {"csv", "txt", "pdf", "docx"}

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

from flask import Flask, render_template, request, redirect, url_for, flash, send_from_directory
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.utils import secure_filename
from models import db, User

from privacy_library.masking import mask_data
from privacy_library.anonymizer import anonymize_data
from privacy_library.encryption import encrypt_data, decrypt_data

import os
import shutil
import re
from datetime import datetime

print("Privacy library loaded")
def log_activity(username, action):

    with open("activity.log", "a") as log:

        timestamp = datetime.now().strftime("%Y-%m-%d %I:%M %p")

        log.write(f"[{timestamp}] {username} {action}\n")

app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = 'uploads'

db.init_app(app)

login_manager = LoginManager()
login_manager.login_view = 'login'
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

with app.app_context():
    db.create_all()

@app.route('/')
def home():
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        existing_user = User.query.filter_by(username=username).first()

        if existing_user:
            flash("Username already exists. Please login or choose another username.")
            return redirect(url_for('register'))

        if len(password) < 12:
            flash("Password must be at least 12 characters long.")
            return redirect(url_for('register'))

        if not re.search(r"[A-Z]", password):
            flash("Password must contain at least one uppercase letter.")
            return redirect(url_for('register'))

        if not re.search(r"[a-z]", password):
            flash("Password must contain at least one lowercase letter.")
            return redirect(url_for('register'))

        if not re.search(r"[0-9]", password):
            flash("Password must contain at least one number.")
            return redirect(url_for('register'))

        if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            flash("Password must contain at least one special character.")
            return redirect(url_for('register'))

        new_user = User(username=username)

        new_user.set_password(password)

        db.session.add(new_user)
        db.session.commit()

        flash("Registration successful. Please login.")

        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        user = User.query.filter_by(username=username).first()

        if not user:
            flash("Username does not exist.")
            return redirect(url_for('login'))

        if not user.check_password(password):
            flash("Incorrect password.")
            return redirect(url_for('login'))

        login_user(user)
        flash("Login successful.")

        log_activity(username, "logged into the system")

        return redirect(url_for('dashboard'))

    return render_template('login.html')
@app.route('/dashboard')
@login_required
def dashboard():
    base = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)
    os.makedirs(base, exist_ok=True)
    files = [
    f for f in os.listdir(base)
    if not f.startswith("backup_")
]
    return render_template('dashboard.html', files=files)

@app.route('/create-folder', methods=['POST'])
@login_required
def create_folder():
    name = request.form['folder']
    base = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)
    os.makedirs(os.path.join(base, name), exist_ok=True)
    return redirect(url_for('dashboard'))

@app.route('/upload', methods=['POST'])
@login_required
def upload():
    file = request.files.get('file')

    if not file or file.filename == "":
        flash("No file selected")
        return redirect(url_for('dashboard'))

    allowed = ('.csv', '.pdf', '.docx', '.txt')
    if not file.filename.lower().endswith(allowed):
        flash("Unsupported file type")
        return redirect(url_for('dashboard'))

    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)
    os.makedirs(user_folder, exist_ok=True)

    filename = secure_filename(file.filename)
    file.save(os.path.join(user_folder, filename))

    flash("File uploaded successfully")
    return redirect(url_for('dashboard'))



    # Ensure the user's upload directory exists
    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)
    os.makedirs(user_folder, exist_ok=True)

    filename = secure_filename(file.filename)
    save_path = os.path.join(user_folder, filename)
    file.save(save_path)

    flash("File uploaded successfully")
    return redirect(url_for('dashboard'))

@app.route('/logout')
@login_required
def logout():

    logout_user()

    flash("Logged out successfully.")

    return redirect(url_for('login'))
@app.route('/anonymize/<filename>')
@login_required
def anonymize_file(filename):

    if not filename.lower().endswith(".csv"):
        flash("Anonymization only supports CSV files")
        return redirect(url_for('dashboard'))

    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)

    input_path = os.path.join(user_folder, filename)

    import pandas as pd

    df = pd.read_csv(input_path)

    for column in df.columns:
        df[column] = df[column].apply(anonymize_data)

    output_filename = f"anonymized_{filename}"

    output_path = os.path.join(user_folder, output_filename)

    df.to_csv(output_path, index=False)

    flash("File anonymized successfully")

    return redirect(url_for('dashboard'))

    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)

    input_path = os.path.join(user_folder, filename)

    import pandas as pd

    df = pd.read_csv(input_path)

    for column in df.columns:
        df[column] = df[column].apply(anonymize_data)

    output_filename = f"anonymized_{filename}"

    output_path = os.path.join(user_folder, output_filename)

    df.to_csv(output_path, index=False)

    flash("File anonymized successfully")

    return redirect(url_for('dashboard'))

@app.route('/mask/<filename>')
@login_required
def mask_file(filename):

    if not filename.lower().endswith(".csv"):
        flash("Masking only supports CSV files")
        return redirect(url_for('dashboard'))

    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)

    input_path = os.path.join(user_folder, filename)

    import pandas as pd

    df = pd.read_csv(input_path)

    for column in df.columns:
        df[column] = df[column].apply(mask_data)

    output_filename = f"masked_{filename}"

    output_path = os.path.join(user_folder, output_filename)

    df.to_csv(output_path, index=False)

    flash("File masked successfully")

    return redirect(url_for('dashboard'))
@app.route('/encrypt/<filename>')
@login_required
def encrypt_file(filename):

    if not filename.lower().endswith(".csv"):
        flash("Encryption only supports CSV files")
        return redirect(url_for('dashboard'))

    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)

    input_path = os.path.join(user_folder, filename)

    import pandas as pd

    df = pd.read_csv(input_path)

    for column in df.columns:
        df[column] = df[column].apply(encrypt_data)

    output_filename = f"encrypted_{filename}"

    output_path = os.path.join(user_folder, output_filename)

    df.to_csv(output_path, index=False)

    flash("File encrypted successfully")

    return redirect(url_for('dashboard'))

@app.route('/secure-delete-data/<filename>')
@login_required
def secure_delete_data(filename):

    if not filename.lower().endswith(".csv"):
        flash("Only CSV files supported")
        return redirect(url_for('dashboard'))

    user_folder = os.path.join(
        app.config['UPLOAD_FOLDER'],
        current_user.username
    )

    os.makedirs(user_folder, exist_ok=True)

    print("USER FOLDER:", user_folder)

    input_path = os.path.join(user_folder, filename)

    import pandas as pd

    df = pd.read_csv(input_path)

    backup_df = df.copy()

    for column in backup_df.columns:
        backup_df[column] = backup_df[column].apply(encrypt_data)

    backup_filename = f"backup_{filename}"

    backup_path = os.path.join(user_folder, backup_filename)

    print("BACKUP PATH:", backup_path)

    backup_df.to_csv(backup_path, index=False)

    for column in df.columns:
        df[column] = "[DELETED]"

    deleted_filename = f"deleted_{filename}"

    deleted_path = os.path.join(user_folder, deleted_filename)

    df.to_csv(deleted_path, index=False)

    flash("Sensitive data securely deleted")

    return redirect(url_for('dashboard'))

@app.route('/restore-data/<filename>')
@login_required
def restore_data(filename):

    import pandas as pd

    user_folder = os.path.join(
        app.config['UPLOAD_FOLDER'],
        current_user.username
    )

    original_name = filename.replace("deleted_", "")

    backup_name = "backup_" + original_name

    backup_path = os.path.join(user_folder, backup_name)

    if not os.path.exists(backup_path):

        flash("No backup found for restoration.", "danger")

        return redirect(url_for('dashboard'))

    df = pd.read_csv(backup_path)

    for column in df.columns:
        df[column] = df[column].apply(decrypt_data)

    restored_name = "restored_" + original_name

    restored_path = os.path.join(user_folder, restored_name)

    df.to_csv(restored_path, index=False)

    flash("Data restored successfully!", "success")

    return redirect(url_for('dashboard'))
    
@app.route('/decrypt/<filename>')
@login_required
def decrypt_file(filename):

    if not filename.lower().endswith(".csv"):
        flash("Decryption only supports CSV files")
        return redirect(url_for('dashboard'))

    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)

    input_path = os.path.join(user_folder, filename)

    import pandas as pd

    df = pd.read_csv(input_path)

    for column in df.columns:

        df[column] = df[column].apply(decrypt_data)

        if "INVALID ENCRYPTED DATA" in df[column].values:
            flash("This file is not encrypted")
            return redirect(url_for('dashboard'))

    output_filename = f"decrypted_{filename}"

    output_path = os.path.join(user_folder, output_filename)

    df.to_csv(output_path, index=False)

    flash("File decrypted successfully")

    return redirect(url_for('dashboard'))

    output_filename = f"decrypted_{filename}"

    output_path = os.path.join(user_folder, output_filename)

    df.to_csv(output_path, index=False)

    flash("File decrypted successfully")

    return redirect(url_for('dashboard'))    

@app.route('/download/<filename>')
@login_required
def download_file(filename):
    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)
    return send_from_directory(user_folder, filename, as_attachment=True)

@app.route('/delete/<filename>')
@login_required
def delete_file(filename):
    user_folder = os.path.join(app.config['UPLOAD_FOLDER'], current_user.username)
    path = os.path.join(user_folder, filename)

    if os.path.exists(path):
        with open(path, "w") as f:
            f.write("0"*1000)   # logical secure wipe
        os.remove(path)

    flash("File securely deleted")
    return redirect(url_for('dashboard'))
