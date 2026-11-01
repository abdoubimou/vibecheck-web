import os
import pickle
import sqlite3
import subprocess

# -------------------------------------------------------------
# 1. SECRET / CLÉ API CODÉE EN DUR (Hardcoded Secrets)
# -------------------------------------------------------------
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DATABASE_PASSWORD = "SuperSecretPassword123!"


def traiter_requete_utilisateur(user_input, filepath, raw_data):
    # -------------------------------------------------------------
    # 2. INJECTION SQL (SQLi) - Construction avec f-string
    # -------------------------------------------------------------
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM users WHERE username = '{user_input}'")

    # -------------------------------------------------------------
    # 3. INJECTION SQL (SQLi) - Concaténation de chaînes (+)
    # -------------------------------------------------------------
    cursor.execute("SELECT * FROM logs WHERE message = '" + user_input + "'")

    # -------------------------------------------------------------
    # 4. INJECTION DE COMMANDE OS - os.system()
    # -------------------------------------------------------------
    os.system("ls -la " + filepath)

    # -------------------------------------------------------------
    # 5. INJECTION DE COMMANDE OS - subprocess avec shell=True
    # -------------------------------------------------------------
    subprocess.run("cat " + filepath, shell=True)

    # -------------------------------------------------------------
    # 6. EXÉCUTION ARBITRAIRE DE CODE (RCE) - eval()
    # -------------------------------------------------------------
    resultat_eval = eval(user_input)

    # -------------------------------------------------------------
    # 7. DÉSÉRIALISATION NON SÉCURISÉE - pickle.loads()
    # -------------------------------------------------------------
    donnees_deserialisees = pickle.loads(raw_data)

    return resultat_eval, donnees_deserialisees