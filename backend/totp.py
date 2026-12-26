import time
from database import get_connection
import os
import pyotp
from cryptography.fernet import Fernet
def get_cipher():
    key = os.environ["TOTP_ENCRYPTION_KEY"]
    return Fernet(key.encode())
def generate_secret():
    return pyotp.random_base32()
def encrypt_secret(secret):
    return get_cipher().encrypt(secret.encode()).decode()
def decrypt_secret(encrypted_secret):
    return get_cipher().decrypt(
        encrypted_secret.encode()
    ).decode()
def generate_provisioning_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="Risk-Based Auth"
    )
def verify_totp(secret, code):
    return pyotp.TOTP(secret).verify(code)
def verify_user_totp(id_user, code):
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return False
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT secret_encrypted, last_used_step
                FROM user_totp
                WHERE id_user = %s AND is_enabled = TRUE
                FOR UPDATE
                """,
                (id_user,)
            )
            record = cursor.fetchone()
            if record is None:
                return False
            secret = decrypt_secret(record["secret_encrypted"])
            totp = pyotp.TOTP(secret)
            current_time = int(time.time())
            current_step = current_time // totp.interval
            last_used_step = record["last_used_step"]
            if last_used_step is not None:
                if current_step <= last_used_step:
                    return False
            if not totp.verify(code, for_time=current_time):
                return False
            cursor.execute(
                """
                UPDATE user_totp
                SET last_used_step = %s
                WHERE id_user = %s
                """,
                (current_step, id_user)
            )
        connection.commit()
        return True
    finally:
        connection.close()