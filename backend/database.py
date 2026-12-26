import pymysql
import os
def get_connection():
    return pymysql.connect(
        host="localhost",
        port=3306,
        user="root",
        password=os.environ["DB_PASSWORD"],
        database="risk_based_auth",
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor
    )