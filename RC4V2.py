from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
from cryptography.hazmat.primitives.ciphers import Cipher

# 1. Define your key
key = "thisisonelongkey"  # Adjust this if your actual key is different
key_bytes = bytes(key, "utf-8")
print("Key: " + key)

# 2. Your provided hexadecimal ciphertext payload
hex_ciphertext = """
eb 3e c6 68 de 7d 9e 02
38 55 44 b9 69 1b c3 8b
9d 56 ab 7d 9d 53 e8 02
c1 86 85 1a d0 5e ad d0
97 2a 75 56 e1 96 2a 60
a1 f6 b2 86 bc 81 11 4a
ac bd
"""

# Clean formatting (remove spaces/newlines) and convert hex to raw bytes
cleaned_hex = hex_ciphertext.replace(" ", "").replace("\n", "")
ciphertext_bytes = bytes.fromhex(cleaned_hex)

# 3. Initialize the ARC4 Cipher structure
rc4_cipher = Cipher(ARC4(key_bytes), mode=None)
rc4_decryptor = rc4_cipher.decryptor()

# 4. Decrypt the raw bytes
try:
    plaintext_bytes_2 = rc4_decryptor.update(ciphertext_bytes) + rc4_decryptor.finalize()
    plaintext_2 = str(plaintext_bytes_2, "utf-8")
    print("Decrypted Plaintext: " + plaintext_2)
except Exception as e:
    print(f"Decryption failed: {e}")
    print("Note: If the text looks corrupted, the password string 'key' is likely incorrect.")
