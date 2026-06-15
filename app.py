from flask import Flask, render_template, request, redirect
from models import db, User, AuditLog
import bcrypt

from flask_login import (
    LoginManager,
    login_user,
    logout_user,
    current_user,
    login_required
)

from sqlalchemy.exc import IntegrityError

app = Flask(__name__)

app.config['SECRET_KEY'] = 'mysecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'

db.init_app(app)

# ---------------- LOGIN ----------------
login_manager = LoginManager()
login_manager.init_app(app)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ---------------- LOG FUNCTION ----------------
def log_action(username, action):
    log = AuditLog(username=username, action=action)
    db.session.add(log)
    db.session.commit()


# ---------------- HOME ----------------
@app.route('/')
def home():
    return "RBAC SYSTEM RUNNING"


# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        try:
            user = User(
                username=request.form['username'],
                email=request.form['email'],
                password=bcrypt.hashpw(
                    request.form['password'].encode('utf-8'),
                    bcrypt.gensalt()
                ),
                role='User'
            )

            db.session.add(user)
            db.session.commit()

            log_action(user.username, "Registered")

            return redirect('/login')

        except IntegrityError:
            return "User already exists"

    return render_template('register.html')


# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        user = User.query.filter_by(username=request.form['username']).first()

        if not user:
            return "User not found"

        if user.account_locked:
            return "Account Locked"

        if bcrypt.checkpw(request.form['password'].encode('utf-8'), user.password):

            user.failed_attempts = 0
            db.session.commit()

            login_user(user)

            log_action(user.username, "Login Success")

            if user.role == "Admin":
                return redirect('/admin')
            elif user.role == "Manager":
                return redirect('/manager')
            else:
                return redirect('/user')

        else:

            user.failed_attempts += 1
            log_action(user.username, "Login Failed")

            if user.failed_attempts >= 5:
                user.account_locked = True
                log_action(user.username, "Account Locked")

            db.session.commit()

            return "Wrong Password"

    return render_template('login.html')


# ---------------- RBAC ----------------
def role_required(roles):

    def wrapper(func):

        def inner(*args, **kwargs):

            if not current_user.is_authenticated:
                return redirect('/login')

            if current_user.role not in roles:
                log_action(current_user.username, "Access Denied")
                return render_template('forbidden.html')

            return func(*args, **kwargs)

        inner.__name__ = func.__name__
        return inner

    return wrapper


# ---------------- ADMIN ----------------
@app.route('/admin')
@role_required(['Admin'])
def admin():
    users = User.query.all()
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).all()
    return render_template('admin.html', users=users, logs=logs)


# ---------------- MANAGER ----------------
@app.route('/manager')
@role_required(['Admin', 'Manager'])
def manager():
    return render_template('manager.html')


# ---------------- USER ----------------
@app.route('/user')
@login_required
def user():
    return render_template('user.html', user=current_user)


# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():

    if current_user.is_authenticated:
        log_action(current_user.username, "Logout")

    logout_user()
    return redirect('/login')


# ---------------- DB ----------------
with app.app_context():
    db.create_all()


if __name__ == '__main__':
    app.run(debug=True)