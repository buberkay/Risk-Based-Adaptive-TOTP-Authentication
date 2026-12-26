from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, RedirectResponse
from pydantic import BaseModel
from pathlib import Path
from threading import Lock
from login_history import save_login_history
from session import (
    create_session,
    get_session_user,
    delete_session,
    SESSION_DURATION
)
from device import (
    is_known_device,
    register_device,
    update_device,
    DEVICE_DURATION
)
from risk_context import collect_risk_context
from ai_agent import assess_risk
import secrets
import time
from database import get_connection
from auth import authenticate_user
from totp import verify_user_totp
app = FastAPI(title="Risk-Based Adaptive TOTP")
BASE_DIR = Path(__file__).resolve().parent.parent
app.mount("/css", StaticFiles(directory=BASE_DIR / "css"), name="css")
app.mount("/js", StaticFiles(directory=BASE_DIR / "js"), name="js")
otp_challenges = {}
challenge_lock = Lock()
CHALLENGE_DURATION = 120
MAX_OTP_ATTEMPTS = 3
class LoginRequest(BaseModel):
    username: str
    password: str
class OTPRequest(BaseModel):
    challenge_token: str
    code: str
@app.get("/")
def home(request: Request):
    token = request.cookies.get("session_token")
    if get_session_user(token):
        return RedirectResponse(
            url="/dashboard",
            status_code=303
        )

    return FileResponse(BASE_DIR / "login.html")
@app.post("/login")
def login(data: LoginRequest, request: Request, response: Response):
    user, password_valid = authenticate_user(
        data.username,
        data.password
    )
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    if not password_valid:
        if user is not None:
            save_login_history(
                user["id_user"],
                ip_address,
                user_agent,
                False
            )
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password."
        )
    device_token = request.cookies.get("device_token")
    risk_context = collect_risk_context(
        user["id_user"],
        device_token,
        ip_address
    )
    print("Risk context:", risk_context)
    risk_assessment = assess_risk(risk_context)

    print("AI Risk Assessment:", risk_assessment)
        # Adaptive TOTP decision
    otp_required = (
        risk_assessment["risk_level"] != "low"
        or not risk_context["known_device"]
        or not risk_context["has_previous_login"]
        or risk_context["ip_changed"] is not False
    )
    print("OTP Required:", otp_required)
    if not otp_required:
        id_user = user["id_user"]
        save_login_history(
            id_user,
            ip_address,
            user_agent,
            True
        )
        update_device(id_user, device_token)
        session_token = create_session(id_user)
        response.set_cookie(
            key="session_token",
            value=session_token,
            httponly=True,
            secure=False,
            samesite="strict",
            max_age=SESSION_DURATION,
            path="/"
        )
        return {
            "status": "success",
            "message": "Authentication successful!"
        }
    challenge_token = secrets.token_urlsafe(32)
    with challenge_lock:
        now = time.monotonic()
        for token in list(otp_challenges):
            if otp_challenges[token]["expires_at"] <= now:
                del otp_challenges[token]
        otp_challenges[challenge_token] = {
            "id_user": user["id_user"],
            "expires_at": now + CHALLENGE_DURATION,
            "attempts": 0
        }
    return {
        "status": "otp_required",
        "message": "Enter your authentication code.",
        "challenge_token": challenge_token
    }
@app.post("/verify-otp")
def verify_otp(data: OTPRequest, request: Request, response: Response):
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    with challenge_lock:
        challenge = otp_challenges.get(data.challenge_token)
        if challenge is None:
            raise HTTPException(
                status_code=401,
                detail="Invalid or expired login request."
            )
        if time.monotonic() >= challenge["expires_at"]:
            del otp_challenges[data.challenge_token]
            raise HTTPException(
                status_code=401,
                detail="Login request expired. Please sign in again."
            )
        challenge["attempts"] += 1
        is_valid = verify_user_totp(
            challenge["id_user"],
            data.code
        )
        if not is_valid:
            save_login_history(
                challenge["id_user"],
                ip_address,
                user_agent,
                False
            )
            if challenge["attempts"] >= MAX_OTP_ATTEMPTS:
                del otp_challenges[data.challenge_token]
                raise HTTPException(
                    status_code=429,
                    detail="Too many attempts. Please sign in again."
                )
            raise HTTPException(
                status_code=401,
                detail="Invalid or already used authentication code."
            )
        del otp_challenges[data.challenge_token]
        save_login_history(
            challenge["id_user"],
            ip_address,
            user_agent,
            True
        )
    id_user = challenge["id_user"]
    device_token = request.cookies.get("device_token")
    if is_known_device(id_user, device_token):
        update_device(id_user, device_token)
    else:
        device_token = register_device(id_user, user_agent)
    response.set_cookie(
        key="device_token",
        value=device_token,
        httponly=True,
        secure=False,
        samesite="strict",
        max_age=DEVICE_DURATION,
        path="/"
    )
    session_token = create_session(challenge["id_user"])
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        secure=False,
        samesite="strict",
        max_age=SESSION_DURATION,
        path="/"
    )
    return {
        "status": "success",
        "message": "Authentication successful!"
    }
@app.get("/dashboard")
def dashboard(request: Request):
    token = request.cookies.get("session_token")
    user = get_session_user(token)
    if user is None:
        return RedirectResponse(url="/", status_code=303)
    return FileResponse(
        BASE_DIR / "dashboard.html",
        headers={"Cache-Control": "no-store"}
    )
@app.get("/me")
def get_current_user(request: Request):
    token = request.cookies.get("session_token")
    user = get_session_user(token)
    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Unauthorized."
        )
    return user
@app.post("/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get("session_token")
    delete_session(token)
    response.delete_cookie(
        key="session_token",
        path="/"
    )
    return {
        "status": "success",
        "message": "Logged out successfully."
    }