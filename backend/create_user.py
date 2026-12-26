from database import get_connection
from argon2 import PasswordHasher
from getpass import getpass
username = input("Username: ")
email = input("Email: ")
password = getpass("Password: ")
ph = PasswordHasher()
password_hash = ph.hash(password)
connection = get_connection()
try:
    with connection.cursor() as cursor:
        sql = """
            INSERT INTO users (username, email, password_hash)
            VALUES (%s, %s, %s)
        """
        cursor.execute(sql, (username, email, password_hash))
    connection.commit()
    print("User created successfully!")
finally:
    connection.close()