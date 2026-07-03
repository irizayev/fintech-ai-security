"""
Intentionally Vulnerable FinTech API — Educational Use Only
Each endpoint is annotated with the OWASP API vulnerability it demonstrates.
"""
import time
from typing import Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from jose import jwt, JWTError

from api.database import db
from api.models import LoginRequest, LoginResponse
from detector.logger import LOG_STORE, RequestLog, SecurityEvent

app = FastAPI(title="Vulnerable FinTech API (Educational)")

# VULN: CORS allows every origin — no allow-list
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# VULN: Weak, hard-coded JWT secret
JWT_SECRET = "weak_secret_123"


# ── Middleware: log every request ────────────────────────────────────────────

@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.time()
    response = await call_next(request)
    duration_ms = (time.time() - start) * 1000

    # X-Simulated-IP lets the attack simulator fake realistic source IPs
    client_ip = request.headers.get(
        "X-Simulated-IP",
        request.client.host if request.client else "unknown",
    )

    user_id: Optional[str] = None
    role: Optional[str] = None
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        try:
            payload = jwt.decode(auth[7:], JWT_SECRET, algorithms=["HS256"])
            user_id = payload.get("sub")
            role = payload.get("role")
        except Exception:
            pass

    LOG_STORE.add_request(RequestLog(
        timestamp=time.time(),
        ip=client_ip,
        method=request.method,
        path=request.url.path,
        status_code=response.status_code,
        user_id=user_id,
        response_time_ms=duration_ms,
        role=role,
    ))

    return response


# ── Auth helper ──────────────────────────────────────────────────────────────

def get_current_user(authorization: Optional[str]):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(authorization[7:], JWT_SECRET, algorithms=["HS256"])
        user = db.get_user(int(payload["sub"]))
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")


# ── Endpoints ────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "healthy", "version": "1.0.0"}


@app.post("/api/auth/login", response_model=LoginResponse)
async def login(credentials: LoginRequest):
    # VULN API2: No rate limiting, no lockout — brute force is trivial
    # VULN: Plain-text password comparison (should use bcrypt)
    user = db.get_user_by_email(credentials.email)
    if not user or user.password != credentials.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = jwt.encode(
        {"sub": str(user.id), "role": user.role},
        JWT_SECRET,
        algorithm="HS256",
    )
    return LoginResponse(token=token, user_id=user.id, message="Login successful")


@app.get("/api/accounts/{account_id}")
async def get_account(
    account_id: int,
    authorization: Optional[str] = Header(None),
    x_simulated_ip: Optional[str] = Header(None),
):
    # VULN API1 — BOLA: authenticates the user but never verifies ownership
    # Fix: add `if account.owner_id != user.id: raise HTTPException(403)`
    user = get_current_user(authorization)
    account = db.get_account(account_id)
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")

    return {
        "id": account.id,
        "account_number": account.account_number,
        "balance": account.balance,
        "account_type": account.account_type,
        "owner_id": account.owner_id,   # VULN: leaks owner info
    }


@app.get("/api/users/me/accounts")
async def get_my_accounts(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    return [
        {"id": a.id, "account_number": a.account_number, "balance": a.balance}
        for a in db.get_user_accounts(user.id)
    ]


@app.put("/api/users/profile")
async def update_profile(
    data: dict,
    authorization: Optional[str] = Header(None),
    x_simulated_ip: Optional[str] = Header(None),
):
    # VULN API3 — Mass Assignment: accepts any field the client sends,
    # including privileged ones like `role` and `balance`.
    # Fix: whitelist allowed fields = {"name", "email"}
    user = get_current_user(authorization)

    sensitive = {"role", "is_admin", "balance", "id", "permissions"}
    attempted = sensitive.intersection(data.keys())
    if attempted:
        client_ip = x_simulated_ip or "127.0.0.1"
        LOG_STORE.add_security_event(SecurityEvent(
            timestamp=time.time(),
            event_type="mass_assignment_attempt",
            ip=client_ip,
            user_id=str(user.id),
            details={"attempted_fields": list(attempted), "payload": data},
        ))

    for key, value in data.items():
        if hasattr(db.users[user.id], key):
            setattr(db.users[user.id], key, value)

    updated = db.users[user.id]
    return {"message": "Profile updated", "user": {
        "id": updated.id,
        "email": updated.email,
        "role": updated.role,
    }}


@app.get("/api/admin/users")
async def admin_get_users(authorization: Optional[str] = Header(None)):
    # VULN API5 — BFLA: validates token but never checks user.role == "admin"
    # Fix: `if user.role != "admin": raise HTTPException(403)`
    get_current_user(authorization)
    return [
        {"id": u.id, "email": u.email, "name": u.name,
         "role": u.role, "password": u.password}  # VULN: exposes passwords
        for u in db.users.values()
    ]


@app.get("/api/admin/transactions")
async def admin_get_transactions(authorization: Optional[str] = Header(None)):
    # VULN API5: same missing role check
    get_current_user(authorization)
    return {"total_volume": 9_999_999, "transactions": []}
