from cryptography.fernet import Fernet

# Generate encryption key
key = Fernet.generate_key()

# Create cipher object
cipher = Fernet(key)

# -------------------------
# ENCRYPT DATA
# -------------------------
def encrypt_data(text):

    return cipher.encrypt(str(text).encode()).decode()

# -------------------------
# DECRYPT DATA
# -------------------------
def decrypt_data(text):

    try:
        return cipher.decrypt(text.encode()).decode()

    except:
        return "INVALID ENCRYPTED DATA"