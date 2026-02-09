import math
import string

# Load common passwords (simple blacklist)
def load_common_passwords(path="common_passwords.txt"):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return set(line.strip() for line in f if line.strip())
    except FileNotFoundError:
        print("[!] common_passwords.txt not found — skipping blacklist check.")
        return set()

# Estimate entropy (bits)
def estimate_entropy(password: str) -> float:
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)

    if pool == 0:
        return 0
    return len(password) * math.log2(pool)

# Check variety
def char_variety(password: str) -> dict:
    return {
        "lowercase": any(c in string.ascii_lowercase for c in password),
        "uppercase": any(c in string.ascii_uppercase for c in password),
        "digits":    any(c in string.digits for c in password),
        "symbols":   any(c in string.punctuation for c in password),
    }

# Basic strength evaluation
def evaluate_password(password: str, common_passwords=set()):
    length = len(password)
    variety = char_variety(password)
    entropy = estimate_entropy(password)
    is_common = password in common_passwords

    # Base score out of 10
    score = 0
    score += min(length // 2, 4)        # up to 4 points for length
    score += sum(variety.values())       # up to 4 points for char variety
    score += 1 if entropy > 50 else 0    # 1 point for decent entropy

    feedback = []
    if length < 8:
        feedback.append("Too short (less than 8 characters).")
    if not variety["uppercase"]:
        feedback.append("Add uppercase letters.")
    if not variety["lowercase"]:
        feedback.append("Add lowercase letters.")
    if not variety["digits"]:
        feedback.append("Add digits.")
    if not variety["symbols"]:
        feedback.append("Add symbols (e.g., !@#$%).")
    if entropy < 50:
        feedback.append("Low estimated entropy.")
    if is_common:
        feedback.append("Password is too common — avoid.")

    # Strength message
    if score >= 8:
        strength = "Very Strong"
    elif score >= 6:
        strength = "Strong"
    elif score >= 4:
        strength = "Moderate"
    else:
        strength = "Weak"

    return {
        "password": password,
        "length": length,
        "variety": variety,
        "entropy_bits": round(entropy, 2),
        "common_password": is_common,
        "score": score,
        "strength": strength,
        "feedback": feedback
    }

# Example usage
if __name__ == "__main__":
    common_pwds = load_common_passwords("common_passwords.txt")
    pwd = input("Enter password to analyze: ")
    result = evaluate_password(pwd, common_pwds)

    print("\n--- Password Analysis Report ---")
    print(f"Password: {result['password']}")
    print(f"Length: {result['length']}")
    print(f"Entropy (bits): {result['entropy_bits']}")
    print(f"Character Variety: {result['variety']}")
    print(f"Common password: {result['common_password']}")
    print(f"Score (0–10): {result['score']}")
    print(f"Strength: {result['strength']}\n")

    if result["feedback"]:
        print("Feedback:")
        for line in result["feedback"]:
            print(f" - {line}")
    else:
        print("Looks good!")
