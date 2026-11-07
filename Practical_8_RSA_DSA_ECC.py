from cryptography.hazmat.primitives import serialization

private_key_str = private_key.private_bytes(
 encoding=serialization.Encoding.PEM,
 format=serialization.PrivateFormat.PKCS8,
 encryption_algorithm=serialization.NoEncryption()
)
# We can print out the private key.
print(private_key_str.decode("utf-8"))

public_key_str = public_key.public_bytes(
 encoding=serialization.Encoding.PEM,
 format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# We can print out the public key.
print(public_key_str.decode("utf-8"))