from database import get_connection
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
ph = PasswordHasher()
def authenticate_user(username, password):
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            sql = """
                SELECT id_user, username, email, password_hash
                FROM users
                WHERE username = %s OR email = %s
            """
            cursor.execute(sql, (username, username))
            user = cursor.fetchone()
        if user is None:
            return None, False
        user_info = {
            "id_user": user["id_user"],
            "username": user["username"],
            "email": user["email"]
        }
        try:
            ph.verify(user["password_hash"], password)
        except VerificationError:
            return user_info, False
        return user_info, True
    finally:
        connection.close()