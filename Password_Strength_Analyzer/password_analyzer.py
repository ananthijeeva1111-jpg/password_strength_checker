import hashlib, hmac, secrets, sqlite3, string, tkinter as tk
from tkinter import messagebox

DB_FILE = "password_history.db"
COMMON = {"password", "password123", "12345678", "123456789", "qwerty123",
          "admin123", "letmein", "welcome123", "iloveyou", "abc123"}

def analyze_password(password):
    checks = {
        "At least 12 characters": len(password) >= 12,
        "Uppercase letter": any(c.isupper() for c in password),
        "Lowercase letter": any(c.islower() for c in password),
        "Number": any(c.isdigit() for c in password),
        "Special character": any(c in string.punctuation for c in password),
        "Not a common password": password.lower() not in COMMON,
        "No four repeated characters": not any(password[i:i+4] == c*4
                                               for i, c in enumerate(password[:-3])),
    }
    score = sum(checks.values())
    if password.lower() in COMMON or len(password) < 8:
        strength = "WEAK"
    elif score >= 6 and len(password) >= 12:
        strength = "STRONG"
    else:
        strength = "MEDIUM"
    suggestions = []
    if len(password) < 12: suggestions.append("Use at least 12 characters.")
    if not checks["Uppercase letter"]: suggestions.append("Add an uppercase letter.")
    if not checks["Lowercase letter"]: suggestions.append("Add a lowercase letter.")
    if not checks["Number"]: suggestions.append("Add a number.")
    if not checks["Special character"]: suggestions.append("Add a special character.")
    if not checks["Not a common password"]: suggestions.append("Avoid common passwords.")
    if not checks["No four repeated characters"]: suggestions.append("Avoid repeated characters.")
    if not suggestions: suggestions.append("Good! This password passes the basic checks.")
    return strength, score, checks, suggestions

def generate_password(length=16):
    alphabet = string.ascii_letters + string.digits + string.punctuation
    while True:
        p = ''.join(secrets.choice(alphabet) for _ in range(max(12, length)))
        if (any(c.islower() for c in p) and any(c.isupper() for c in p)
            and any(c.isdigit() for c in p) and any(c in string.punctuation for c in p)):
            return p

class History:
    def __init__(self):
        with sqlite3.connect(DB_FILE) as db:
            db.execute("CREATE TABLE IF NOT EXISTS history (salt BLOB, digest BLOB)")
    @staticmethod
    def digest(password, salt):
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    def used(self, password):
        with sqlite3.connect(DB_FILE) as db:
            rows = db.execute("SELECT salt,digest FROM history").fetchall()
        return any(hmac.compare_digest(self.digest(password, salt), digest)
                   for salt, digest in rows)
    def save(self, password):
        salt = secrets.token_bytes(16)
        digest = self.digest(password, salt)
        with sqlite3.connect(DB_FILE) as db:
            db.execute("INSERT INTO history VALUES (?,?)", (salt, digest))

class App:
    def __init__(self, root):
        self.root = root
        root.title("Password Strength Analyzer")
        root.geometry("590x590")
        self.history = History()
        self.use_history = tk.BooleanVar(value=False)
        self.show = tk.BooleanVar(value=False)

        tk.Label(root, text="Password Strength Analyzer",
                 font=("Arial", 20, "bold")).pack(pady=16)
        tk.Label(root, text="Enter a sample password to analyze").pack()
        self.entry = tk.Entry(root, width=42, show="•", font=("Arial", 13))
        self.entry.pack(pady=12)
        self.entry.bind("<Return>", lambda e: self.check())
        tk.Checkbutton(root, text="Show password", variable=self.show,
                      command=lambda: self.entry.config(show="" if self.show.get() else "•")).pack()
        tk.Checkbutton(root, text="Optional: check/save local password history",
                       variable=self.use_history).pack(pady=5)

        row = tk.Frame(root); row.pack(pady=8)
        tk.Button(row, text="Check Strength", command=self.check).grid(row=0,column=0,padx=5)
        tk.Button(row, text="Generate Password", command=self.generate).grid(row=0,column=1,padx=5)

        self.rating = tk.Label(root, text="Strength: —", font=("Arial", 15, "bold"))
        self.rating.pack(pady=8)
        tk.Label(root, text="Password checks", font=("Arial", 12, "bold")).pack()
        self.checks = tk.Text(root, height=8, width=62, state="disabled")
        self.checks.pack(padx=10, pady=5)
        tk.Label(root, text="Suggestions", font=("Arial", 12, "bold")).pack()
        self.suggestions = tk.Text(root, height=5, width=62, state="disabled")
        self.suggestions.pack(padx=10, pady=5)
        tk.Label(root, text="Educational demo: do not enter a real account password.",
                 fg="gray", wraplength=540).pack(pady=8)

    def show_text(self, box, text):
        box.config(state="normal"); box.delete("1.0", tk.END)
        box.insert(tk.END, text); box.config(state="disabled")

    def check(self):
        p = self.entry.get()
        if not p:
            messagebox.showinfo("Enter password", "Please enter a sample password.")
            return
        rating, score, checks, tips = analyze_password(p)
        extra = ""
        if self.use_history.get():
            if self.history.used(p):
                rating = "WEAK"
                extra = "\\n⚠ Password was found in this local history."
                tips.insert(0, "Choose a password you have not used before.")
            else:
                self.history.save(p)
                extra = "\\n✓ Not found in saved local history."
        self.rating.config(text=f"Strength: {rating} ({score}/7 checks)")
        self.show_text(self.checks, "\\n".join(("✓ " if ok else "✗ ")+k
                                               for k,ok in checks.items()) + extra)
        self.show_text(self.suggestions, "\\n".join("• "+t for t in tips))

    def generate(self):
        p = generate_password()
        self.entry.delete(0, tk.END); self.entry.insert(0, p)
        self.show.set(True); self.entry.config(show="")
        self.check()

if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
