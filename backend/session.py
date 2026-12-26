import secrets
import hashlib
from database import get_connection
SESSION_DURATION = 3600
def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()
def create_session(id_user):
    token = secrets.token_urlsafe(32)
    token_hash = hash_token(token)
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO user_sessions
                    (id_user, session_token_hash, expires_at)
                VALUES (
                    %s,
                    %s,
                    DATE_ADD(NOW(), INTERVAL %s SECOND)
                )
                """,
                (id_user, token_hash, SESSION_DURATION)
            )
        connection.commit()
        return token
    finally:
        connection.close()
def get_session_user(token):
    if not token:
        return None
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT u.id_user, u.username, u.email
                FROM user_sessions s
                INNER JOIN users u
                    ON s.id_user = u.id_user
                WHERE s.session_token_hash = %s
                    AND s.expires_at > NOW()
                """,
                (hash_token(token),)
            )
            return cursor.fetchone()
    finally:
        connection.close()
def delete_session(token):
    if not token:
        return
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                DELETE FROM user_sessions
                WHERE session_token_hash = %s
                """,
                (hash_token(token),)
            )
        connection.commit()
    finally:
        connection.close()