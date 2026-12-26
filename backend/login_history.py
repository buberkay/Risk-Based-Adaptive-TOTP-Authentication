from database import get_connection
def save_login_history(id_user, ip_address, user_agent, login_success):
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            sql = """
                INSERT INTO login_history
                    (id_user, ip_address, user_agent, login_success)
                VALUES (%s, %s, %s, %s)
            """
            cursor.execute(
                sql,
                (id_user, ip_address, user_agent, login_success)
            )
        connection.commit()
    finally:
        connection.close()