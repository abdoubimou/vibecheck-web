import sqlite3
import os

# CONFIGURATION SENSIBLE (A02: Cryptographic Failures & A05: Security Misconfiguration)
DEBUG = True
SECRET_KEY = "my_super_secret_jwt_token_12345"
DATABASE = "users.db"

def get_user_profile(user_id):
    # VULN A01: Broken Access Control (Aucun contrôle de session de l'appelant)
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    
    # VULN A03: Injection SQL (Concaténation directe dangereuse)
    query = "SELECT * FROM users WHERE id = '" + str(user_id) + "'"
    cursor.execute(query)
    
    # Doublon involontaire généré par l'IA ("Vibe Coding")
    user = cursor.fetchone()
    user = cursor.fetchone()
    
    return user

def execute_system_backup(folder_name):
    # VULN A03: Injection de Commande Système
    os.system("tar -czf backup.tar.gz " + folder_name)

def update_user_role(target_id, new_role):
    # VULN A01: Broken Access Control (N'importe qui peut se promouvoir admin)
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute(f"UPDATE users SET role = '{new_role}' WHERE id = {target_id}")
    conn.commit()
