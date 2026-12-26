import qrcode
from pathlib import Path
from database import get_connection
from totp import (
    generate_secret,
    encrypt_secret,
    generate_provisioning_uri,
    verify_totp
)
username = input("Username: ")
connection = get_connection()
try:
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT id_user FROM users WHERE username = %s",
            (username,)
        )
        user = cursor.fetchone()
        if user is None:
            print("User not found.")
            raise SystemExit
        cursor.execute(
            "SELECT id_totp FROM user_totp WHERE id_user = %s",
            (user["id_user"],)
        )
        if cursor.fetchone():
            print("TOTP is already configured.")
            raise SystemExit
        secret = generate_secret()
        encrypted_secret = encrypt_secret(secret)
        uri = generate_provisioning_uri(secret, username)
        qr_path = Path(__file__).parent / "totp_qr.png"
        qr = qrcode.make(uri)
        qr.save(qr_path)
        try:
            print("QR code created:", qr_path)
            code = input("Enter Google Authenticator code: ").strip()
            if not verify_totp(secret, code):
                print("Invalid OTP code.")
                raise SystemExit
            cursor.execute(
                """
                INSERT INTO user_totp
                    (id_user, secret_encrypted, is_enabled)
                VALUES (%s, %s, TRUE)
                """,
                (user["id_user"], encrypted_secret)
            )
            connection.commit()
            print("TOTP configured successfully!")
        finally:
            qr_path.unlink(missing_ok=True)
finally:
    connection.close()