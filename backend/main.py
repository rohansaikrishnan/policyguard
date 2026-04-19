import os
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from dotenv import load_dotenv
from analyzer import analyze_policy
from agent import run_agent
from auth import (
    hash_password, verify_password,
    create_access_token, decode_token,
    fake_users_db
)

load_dotenv()

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()

# --- Models ---
class PolicyRequest(BaseModel):
    policy: dict

class UserRequest(BaseModel):
    username: str
    password: str

# --- Auth helper ---
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        return decode_token(credentials.credentials)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

# --- Endpoints ---
@app.get("/")
def root():
    return {"message": "PolicyGuard is running"}

@app.post("/register")
def register(user: UserRequest):
    if user.username in fake_users_db:
        raise HTTPException(status_code=400, detail="Username already exists")
    fake_users_db[user.username] = hash_password(user.password)
    return {"message": f"User '{user.username}' registered successfully"}

@app.post("/login")
def login(user: UserRequest):
    hashed = fake_users_db.get(user.username)
    if not hashed or not verify_password(user.password, hashed):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token(user.username)
    return {"access_token": token, "token_type": "bearer"}

@app.post("/audit")
def audit_policy(request: PolicyRequest, username: str = Depends(get_current_user)):
    findings = analyze_policy(request.policy)
    agent_response = run_agent(request.policy, findings)
    return {
        "findings_count": len(findings),
        "findings": findings,
        "explanation": agent_response["explanation"],
        "rewritten_policy": agent_response["rewritten_policy"],
        "tools_called": agent_response["tools_called"]
    }