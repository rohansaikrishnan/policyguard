# 🛡️ PolicyGuard — AI-Powered IAM Policy Auditor

PolicyGuard is a full-stack security tool that audits AWS IAM policies for misconfigurations using AI-powered analysis. It detects critical vulnerabilities, explains attack scenarios in plain English, and generates least-privilege policy rewrites.

**[Live Demo](#)** | **[Backend API Docs](#)**

---

## Features

- **AI Agent with Tool Calling** — Uses Claude API with ReAct-style reasoning to iteratively look up AWS action definitions and known attack scenarios before generating its analysis
- **Rule-Based Detection** — Catches critical misconfigurations including wildcard actions, wildcard resources, full admin access, NotAction abuse, and missing conditions on sensitive actions
- **Plain-English Explanations** — Explains why each finding is dangerous and what an attacker could do if they exploited it
- **Least-Privilege Rewrites** — Automatically generates a corrected policy scoped to specific ARNs
- **JWT Authentication** — Secured endpoints with token-based auth, bcrypt password hashing, and session management

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Frontend | React |
| Backend | FastAPI (Python) |
| AI Agent | Anthropic Claude API |
| Auth | JWT (python-jose + bcrypt) |
| Policy Analysis | Custom rule engine |
| AWS Docs Lookup | AWS Documentation API |

---

## Architecture
User → React Frontend → FastAPI Backend
↓
Rule-Based Analyzer
↓
Claude AI Agent
↙         ↘
get_action_details   get_attack_scenarios
(AWS Docs API)       (Curated knowledge base)
↘         ↙
Final Analysis +
Least-Privilege Rewrite

---

## Getting Started

### Prerequisites
- Python 3.11+
- Node.js 18+
- Anthropic API key

### Backend Setup
```bash
cd backend
python -m venv venv
venv\Scripts\activate  # Windows
pip install -r requirements.txt
```

Create a `.env` file in the `backend/` folder:
ANTHROPIC_API_KEY=your_key_here
JWT_SECRET_KEY=your_secret_here

Start the backend:
```bash
uvicorn main:app --reload
```

### Frontend Setup
```bash
cd frontend
npm install
npm start
```

Visit `http://localhost:3000`

---

## Usage

1. Register an account and log in
2. Paste an AWS IAM policy JSON into the editor
3. Click **Analyze Policy**
4. Review severity-ranked findings, AI explanation, and the rewritten policy

### Example — Worst Case Policy
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "*",
      "Resource": "*"
    }
  ]
}
```
This triggers a CRITICAL finding for full admin access — equivalent to AWS root access.

---

## Motivation

Built to complement professional IAM review work across 200+ AWS accounts. AWS IAM Access Analyzer detects external resource exposure but doesn't explain findings in plain English or suggest rewrites. PolicyGuard closes that gap.

---

## Author

**Rohan Krishnan**
[LinkedIn](https://linkedin.com/in/rohanskrishnan) | [GitHub](https://github.com/rohansaikrishnan)