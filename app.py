from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import sqlite3
import hashlib
import secrets
from functools import wraps
import os
from supabase import create_client, Client
import requests
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

# Supabase configuration
SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_API_KEY")
supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

# OAuth Configuration
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET =  os.getenv("GOOGLE_CLIENT_SECRET")
FACEBOOK_APP_ID =os.getenv("FACEBOOK_CLIENT_ID")
FACEBOOK_APP_SECRET =  os.getenv("FACEBOOK_CLIENT_SECRET")

# Initialize SQLite database
def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT,
            provider TEXT DEFAULT 'local',
            provider_id TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active BOOLEAN DEFAULT 1
        )
    ''')
    conn.commit()
    conn.close()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(password, hash):
    return hashlib.sha256(password.encode()).hexdigest() == hash

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def get_user_by_email(email):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE email = ?', (email,))
    user = cursor.fetchone()
    conn.close()
    return user

def create_user(username, email, provider='local', provider_id=None, password=None):
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    try:
        password_hash = hash_password(password) if password else None
        cursor.execute('''
            INSERT INTO users (username, email, password_hash, provider, provider_id)
            VALUES (?, ?, ?, ?, ?)
        ''', (username, email, password_hash, provider, provider_id))
        user_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return user_id
    except sqlite3.IntegrityError:
        conn.close()
        return None

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        
        user = get_user_by_email(email)
        if user and user[3] and verify_password(password, user[3]):  # user[3] is password_hash
            session['user_id'] = user[0]
            session['username'] = user[1]
            session['provider'] = user[4]
            flash('Login successful!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid credentials!', 'error')
    
    return render_template('auth.html', mode='login')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        
        if get_user_by_email(email):
            flash('Email already exists!', 'error')
        else:
            user_id = create_user(username, email, password=password)
            if user_id:
                session['user_id'] = user_id
                session['username'] = username
                session['provider'] = 'local'
                flash('Account created successfully!', 'success')
                return redirect(url_for('dashboard'))
            else:
                flash('Error creating account!', 'error')
    
    return render_template('auth.html', mode='signup')

@app.route('/auth/google')
def google_auth():
    # Redirect to Supabase Google OAuth
    google_auth_url = f"{SUPABASE_URL}/auth/v1/authorize?provider=google&redirect_to={request.url_root}auth/callback/google"
    return redirect(google_auth_url)

@app.route('/token-redirect')
def token_redirect():
    return render_template('token-redirect.html')

@app.route('/auth/facebook')
def facebook_auth():
    # Redirect to Supabase, which redirects to token-redirect
    redirect_to = f"{request.url_root}token-redirect"
    facebook_auth_url = f"{SUPABASE_URL}/auth/v1/authorize?provider=facebook&redirect_to={redirect_to}"
    return redirect(facebook_auth_url)


@app.route('/auth/callback/google')
def google_callback():
    # Handle Google OAuth callback
    access_token = request.args.get('access_token')
    if access_token:
        try:
            # Get user info from Supabase
            response = supabase.auth.get_user(access_token)
            user_data = response.user
            
            email = user_data.email
            username = user_data.user_metadata.get('full_name', email.split('@')[0])
            provider_id = user_data.id
            
            # Check if user exists
            existing_user = get_user_by_email(email)
            if existing_user:
                user_id = existing_user[0]
                username = existing_user[1]
            else:
                user_id = create_user(username, email, provider='google', provider_id=provider_id)
            
            if user_id:
                session['user_id'] = user_id
                session['username'] = username
                session['provider'] = 'google'
                flash('Google login successful!', 'success')
                return redirect(url_for('dashboard'))
        except Exception as e:
            flash('Google authentication failed!', 'error')
    
    return redirect(url_for('login'))

@app.route('/auth/callback/facebook')
def facebook_callback():
    # Handle Facebook OAuth callback
    access_token = request.args.get('access_token')
    if access_token:
        try:
            # Get user info from Supabase
            response = supabase.auth.get_user(access_token)
            user_data = response.user
            
            email = user_data.email
            username = user_data.user_metadata.get('full_name', email.split('@')[0])
            provider_id = user_data.id
            
            # Check if user exists
            existing_user = get_user_by_email(email)
            if existing_user:
                user_id = existing_user[0]
                username = existing_user[1]
            else:
                user_id = create_user(username, email, provider='facebook', provider_id=provider_id)
            
            if user_id:
                session['user_id'] = user_id
                session['username'] = username
                session['provider'] = 'facebook'
                flash('Facebook login successful!', 'success')
                return redirect(url_for('dashboard'))
        except Exception as e:
            flash('Facebook authentication failed!', 'error')
    
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', 
                         username=session.get('username'),
                         provider=session.get('provider'))

@app.route('/logout')
def logout():
    # Sign out from Supabase if OAuth user
    if session.get('provider') in ['google', 'facebook']:
        try:
            supabase.auth.sign_out()
        except:
            pass
    
    session.clear()
    flash('Logged out successfully!', 'success')
    return redirect(url_for('index'))

@app.route('/profile')
@login_required
def profile():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],))
    user = cursor.fetchone()
    conn.close()
    
    return render_template('profile.html', user=user)

if __name__ == '__main__':
    init_db()
    app.run(debug=True)