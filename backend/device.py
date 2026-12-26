import secrets
import hashlib
from database import get_connection
DEVICE_DURATION = 30 * 24 * 60 * 60
def hash_device_token(token):
    return hashlib.sha256(token.encode()).hexdigest()
def is_known_device(id_user, token):
    if not token:
        return False
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id_device
                FROM user_devices
                WHERE id_user = %s
                    AND device_token_hash = %s
                    AND last_seen >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                """,
                (id_user, hash_device_token(token))
            )
            return cursor.fetchone() is not None
    finally:
        connection.close()
def register_device(id_user, user_agent):
    token = secrets.token_urlsafe(32)
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO user_devices
                    (id_user, device_token_hash, device_name)
                VALUES (%s, %s, %s)
                """,
                (
                    id_user,
                    hash_device_token(token),
                    (user_agent or "Unknown")[:255]
                )
            )
        connection.commit()
        return token
    finally:
        connection.close()
def update_device(id_user, token):
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                UPDATE user_devices
                SET last_seen = NOW()
                WHERE id_user = %s
                    AND device_token_hash = %s
                """,
                (id_user, hash_device_token(token))
            )
        connection.commit()
    finally:
        connection.close()