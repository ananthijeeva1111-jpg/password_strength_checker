# Password Strength Analyzer

## Features
- Checks length, uppercase/lowercase letters, numbers, and symbols
- Flags a small list of common passwords and repeated-character patterns
- Displays WEAK, MEDIUM, or STRONG ratings
- Provides suggestions to improve passwords
- Generates random passwords using Python's secure `secrets` module
- Optional SQLite history checks reuse; stores salted PBKDF2 hashes, never plain-text passwords

## Requirements
Python 3.9+ with Tkinter and SQLite (normally included with Python). No pip packages required.

## Run
Extract this ZIP, open a terminal in the folder, and run:

    python password_analyzer.py

On some systems use `python3 password_analyzer.py`.

## Use
Enter a test password and click Check Strength. The Generate Password button creates a random password.
The history checkbox is optional; enabling it creates `password_history.db` locally.

## Security note
This is an educational project, not a professional auditing tool. Its common-password list is limited.
Do not enter your real email, banking, or social account password. Use a password manager and unique passwords.
