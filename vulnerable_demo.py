# Vulnerable Demo File for Security Code Review Scanner
# DO NOT deploy this code to production environments!

import os
import sqlite3
import pickle
import hashlib
import subprocess

# --- VULNERABILITY 1: Hardcoded Secrets & Credentials ---
# Scanner should flag these assignments as high-severity secrets leaks.
API_KEY = "ca_live_8fa093d7c2b5e9f8a4e3b1c0"
DB_PASSWORD = "AdminSuperSecretPassword123!"
JWT_SECRET = "shhhh-its-a-secret-key-123456789"


# --- VULNERABILITY 2: SQL Injection (SQLi) ---
# Direct string formatting into a database query bypasses query parameters.
def get_user_profile(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    
    # UNSAFE: String interpolation allows SQL Injection
    query = "SELECT id, email, role FROM accounts WHERE username = '%s'" % username
    cursor.execute(query)
    
    # ALTERNATIVE UNSAFE: Using format()
    query_2 = "SELECT * FROM accounts WHERE username = '{}'".format(username)
    cursor.execute(query_2)
    
    return cursor.fetchone()


# --- VULNERABILITY 3: OS Command Injection ---
# Executing shell utilities directly by joining raw string arguments.
def ping_service(host):
    # UNSAFE: os.system with interpolated raw parameter
    cmd = "ping -c 1 " + host
    os.system(cmd)


def check_disk_space(folder):
    # UNSAFE: subprocess with shell=True and user input
    result = subprocess.run(f"df -h {folder}", shell=True, capture_output=True, text=True)
    return result.stdout


# --- VULNERABILITY 4: Unsafe Deserialization ---
# Unpickling untrusted data leads to remote code execution (RCE).
def restore_session(session_bytes):
    # UNSAFE: pickle.loads on unverified user payloads
    session_data = pickle.loads(session_bytes)
    return session_data


# --- VULNERABILITY 5: Weak Cryptographic Algorithms ---
# MD5 and SHA-1 are cryptographically broken and vulnerable to collisions.
def secure_password_hash(password):
    # UNSAFE: Use of MD5 for password storage
    hasher = hashlib.md5()
    hasher.update(password.encode('utf-8'))
    return hasher.hexdigest()


def generate_checksum(data):
    # UNSAFE: Use of SHA-1
    return hashlib.sha1(data.encode()).hexdigest()


# --- VULNERABILITY 6: Cross-Site Scripting (XSS) / Unsafe Render ---
# Interpolating raw inputs into HTML strings allows script injection.
def generate_user_welcome_page(user_display_name):
    # UNSAFE: raw user-input rendered directly into HTML without escaping
    html = f"""
    <html>
        <head><title>Dashboard</title></head>
        <body>
            <h1>Welcome back, {user_display_name}!</h1>
            <p>Your session is active.</p>
        </body>
    </html>
    """
    return html

print("Vulnerable demo code initialized.")
