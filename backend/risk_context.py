from database import get_connection
from device import is_known_device
def collect_risk_context(id_user, device_token, ip_address):
    known_device = is_known_device(id_user, device_token)
    connection = get_connection()
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT ip_address,
                    TIMESTAMPDIFF(
                        SECOND, created_at, NOW()
                    ) AS seconds_since_login
                FROM login_history
                WHERE id_user = %s
                    AND login_success = TRUE
                ORDER BY created_at DESC, id_login DESC
                LIMIT 1
                """,
                (id_user,)
            )
            last_login = cursor.fetchone()
            cursor.execute(
                """
                SELECT COUNT(*) AS failed_attempts
                FROM login_history
                WHERE id_user = %s
                    AND login_success = FALSE
                    AND created_at >= DATE_SUB(
                        NOW(), INTERVAL 30 MINUTE
                    )
                """,
                (id_user,)
            )
            failed_attempts = cursor.fetchone()["failed_attempts"]
    finally:
        connection.close()
    ip_changed = None
    hours_since_last_login = None
    if last_login is not None:
        if ip_address and last_login["ip_address"]:
            ip_changed = (
                last_login["ip_address"] != ip_address
            )
        hours_since_last_login = round(
            last_login["seconds_since_login"] / 3600, 2
        )
    return {
        "known_device": known_device,
        "ip_changed": ip_changed,
        "failed_attempts_last_30_minutes": failed_attempts,
        "hours_since_last_login": hours_since_last_login,
        "has_previous_login": last_login is not None
    }