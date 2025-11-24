from flask import Flask, render_template, request, redirect, session
from db import get_db
import hashlib
import os

app = Flask(__name__)

app.secret_key = os.getenv("SECRET_KEY")

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = hash_password(request.form["password"])

        db = get_db()
        cursor = db.cursor(dictionary=True)

        cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
        user = cursor.fetchone()

        if not user:
            return "User does not exist"
        
        if user["isLocked"] == 1:
            return "Maximum limit of login attempts has been reached."
        if user["Password"] == password:

            cursor.execute("UPDATE users SET FailedAttempts = 0 WHERE UserID = %s", (user["UserID"],))
            db.commit()

            session["user_id"] = user["UserID"]
            return redirect("/home")
    
        else:
            new_attempts = user["FailedAttempts"] + 1
            lock = 1 if new_attempts >= 3 else 0

            cursor.execute("UPDATE users SET FailedAttempts = %s, isLocked = %s Where UserID = %s", (new_attempts, lock, user["UserID"])
            )
            db.commit()

            return f"Wrong password. Attempts: {new_attempts}/3"

    
    return render_template("login.html")

@app.route("/home")
def home():
    if "user_id" not in session:
        return redirect("/")
    return render_template("home.html")

if __name__ == "__main__":
    app.run(debug=True)



