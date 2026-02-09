import time

# -------------------------------
# Simulated User Database
# -------------------------------
USER_DB = {
    "admin": "admin123",   # weak password (for demo)
    "user1": "password1"
}

# -------------------------------
# Login Function (Target System)
# -------------------------------
def login(username, password):
    if username in USER_DB and USER_DB[username] == password:
        return True
    return False

# -------------------------------
# Brute Force Attack Simulator
# -------------------------------
def brute_force_attack(username, wordlist):
    print("\n🔓 Starting Brute Force Attack Simulation...")
    attempts = 0
    start_time = time.time()

    for pwd in wordlist:
        attempts += 1
        print(f"Trying: {pwd}")
        if login(username, pwd):
            end_time = time.time()
            print("\n✅ Password Found!")
            print(f"Username: {username}")
            print(f"Password: {pwd}")
            print(f"Attempts: {attempts}")
            print(f"Time Taken: {round(end_time - start_time, 2)} seconds")
            return
        time.sleep(0.1)  # slow down to simulate real attempts

    print("\n❌ Password not found in wordlist.")
    print(f"Attempts: {attempts}")

# -------------------------------
# Wordlist (Attacker Dictionary)
# -------------------------------
wordlist = [
    "123456",
    "password",
    "admin",
    "admin123",
    "letmein",
    "qwerty",
    "welcome",
    "root",
    "toor",
    "password1"
]

# -------------------------------
# Run Simulation
# -------------------------------
if __name__ == "__main__":
    print("=== Educational Login Attack Simulator ===")
    target_user = input("Enter target username: ")
    brute_force_attack(target_user, wordlist)
