# ── INSTALL KARO ──
# pip install fastapi uvicorn mysql-connector-python bcrypt python-jose pdfplumber anthropic python-multipart

from fastapi import FastAPI, HTTPException, Depends, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from typing import Optional
import mysql.connector
import bcrypt
import jwt
import pdfplumber
import anthropic
import tempfile
import os
from datetime import datetime, timedelta

# ── CONFIG ──
DB_CONFIG = {
    "host": "caboose.proxy.rlwy.net",
    "port": 17146,
    "user": "root",
    "password": "TyyCoXebMQcKligBleEiEgbDInyEyYUF",
    "database": "railway"
}
JWT_SECRET = "examai_secret_key_change_this"
JWT_EXPIRY = 60 * 15  # 15 min
ANTHROPIC_API_KEY = "your_anthropic_api_key"  # apni key daalo

app = FastAPI(title="ExamAI API")

# CORS — React frontend allow karo
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "https://examai-pro-app.netlify.app"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()

# ── DATABASE SETUP ──
def get_db():
    return mysql.connector.connect(**DB_CONFIG)

def init_db():
    """Pehli baar run karo — tables banayega"""
    conn = mysql.connector.connect(
        host="caboose.proxy.rlwy.net",
        port=17146,
        user="root",
        password="TyyCoXebMQcKligBleEiEgbDInyEyYUF",
        database="railway"
    )
    cursor = conn.cursor()
    
    # Users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(100) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            exam_type ENUM('UP SI','NEET','GATE','UPSSC') DEFAULT 'UP SI',
            role ENUM('student','admin') DEFAULT 'student',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP NULL
        )
    """)
    
    # Documents table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS documents (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            filename VARCHAR(255) NOT NULL,
            exam_type VARCHAR(50),
            summary TEXT,
            important_points JSON,
            upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)
    
    # MCQ Questions table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mcq_questions (
            id INT AUTO_INCREMENT PRIMARY KEY,
            doc_id INT NOT NULL,
            user_id INT NOT NULL,
            question TEXT NOT NULL,
            option_a VARCHAR(255),
            option_b VARCHAR(255),
            option_c VARCHAR(255),
            option_d VARCHAR(255),
            correct_answer INT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (doc_id) REFERENCES documents(id) ON DELETE CASCADE
        )
    """)
    
    # Quiz Attempts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS quiz_attempts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            doc_id INT NOT NULL,
            score INT NOT NULL,
            total_questions INT NOT NULL,
            percentage DECIMAL(5,2),
            time_taken INT,
            attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (doc_id) REFERENCES documents(id)
        )
    """)
    
    # Bookmarks table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS bookmarks (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            doc_id INT NOT NULL,
            bookmark_type ENUM('note','mcq') DEFAULT 'note',
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (doc_id) REFERENCES documents(id)
        )
    """)
    
    # Chat History table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS chat_history (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            doc_id INT,
            role ENUM('user','ai') NOT NULL,
            message TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)
    
    conn.commit()
    cursor.close()
    conn.close()
    print("✅ Database & Tables ready!")

# ── AUTH HELPERS ──
def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode(), hashed.encode())

def create_token(user_id: int, role: str) -> str:
    payload = {
        "user_id": user_id,
        "role": role,
        "exp": datetime.utcnow() + timedelta(minutes=JWT_EXPIRY)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=["HS256"])
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Session expired, dobara login karein")
    except:
        raise HTTPException(status_code=401, detail="Invalid token")

# ── MODELS ──
class RegisterModel(BaseModel):
    name: str
    email: str
    password: str
    exam_type: str = "UP SI"
    role: str = "student"

class LoginModel(BaseModel):
    email: str
    password: str

class ScoreModel(BaseModel):
    doc_id: int
    score: int
    total_questions: int
    time_taken: Optional[int] = None

class BookmarkModel(BaseModel):
    doc_id: int
    bookmark_type: str
    content: str

class ChatModel(BaseModel):
    message: str
    doc_id: Optional[int] = None
    exam_type: str = "UP SI"

# ── AUTH ROUTES ──
@app.post("/auth/register")
def register(data: RegisterModel):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id FROM users WHERE email = %s", (data.email,))
        if cursor.fetchone():
            raise HTTPException(status_code=400, detail="Email already registered hai")
        
        hashed = hash_password(data.password)
        cursor.execute(
            "INSERT INTO users (name, email, password_hash, exam_type, role) VALUES (%s,%s,%s,%s,%s)",
            (data.name, data.email, hashed, data.exam_type, data.role)
        )
        conn.commit()
        user_id = cursor.lastrowid
        token = create_token(user_id, data.role)
        return {"token": token, "user": {"id": user_id, "name": data.name, "email": data.email, "role": data.role, "exam_type": data.exam_type}}
    finally:
        cursor.close(); conn.close()

@app.post("/auth/login")
def login(data: LoginModel):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT * FROM users WHERE email = %s", (data.email,))
        user = cursor.fetchone()
        if not user or not verify_password(data.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Galat email ya password")
        
        # Last login update karo
        cursor.execute("UPDATE users SET last_login = NOW() WHERE id = %s", (user["id"],))
        conn.commit()
        
        token = create_token(user["id"], user["role"])
        return {"token": token, "user": {"id": user["id"], "name": user["name"], "email": user["email"], "role": user["role"], "exam_type": user["exam_type"]}}
    finally:
        cursor.close(); conn.close()

# ── PDF & AI ROUTES ──
@app.post("/upload")
async def upload_pdf(file: UploadFile = File(...), current_user=Depends(get_current_user)):
    if not file.filename.endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Sirf PDF files allowed hain")
    
    # PDF text extract karo
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as tmp:
        tmp.write(await file.read())
        tmp_path = tmp.name
    
    pages = {}
    with pdfplumber.open(tmp_path) as pdf:
        for i, page in enumerate(pdf.pages):
            text = page.extract_text()
            if text:
                pages[i+1] = text
    os.unlink(tmp_path)
    
    full_text = " ".join(pages.values())[:4000]  # first 4000 chars
    
    # Claude se summary & MCQs generate karo
    client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=2000,
        messages=[{
            "role": "user",
            "content": f"""
            Yeh document analyze karo aur JSON format mein return karo (koi extra text mat likhna):
            {{
              "summary": "2-3 line summary in Hindi",
              "important_points": ["point1", "point2", "point3", "point4", "point5"],
              "mcqs": [
                {{"q": "question", "opts": ["A","B","C","D"], "ans": 0}},
                ...10 MCQs total
              ]
            }}
            
            Document: {full_text}
            """
        }]
    )
    
    import json
    try:
        ai_data = json.loads(response.content[0].text)
    except:
        ai_data = {"summary": "Summary generate nahi ho saki", "important_points": [], "mcqs": []}
    
    # DB mein save karo
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO documents (user_id, filename, summary, important_points) VALUES (%s,%s,%s,%s)",
            (current_user["user_id"], file.filename, ai_data["summary"], json.dumps(ai_data["important_points"]))
        )
        doc_id = cursor.lastrowid
        
        # MCQs save karo
        for mcq in ai_data.get("mcqs", []):
            cursor.execute(
                "INSERT INTO mcq_questions (doc_id, user_id, question, option_a, option_b, option_c, option_d, correct_answer) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (doc_id, current_user["user_id"], mcq["q"], mcq["opts"][0], mcq["opts"][1], mcq["opts"][2], mcq["opts"][3], mcq["ans"])
            )
        conn.commit()
        return {"doc_id": doc_id, "summary": ai_data["summary"], "important_points": ai_data["important_points"], "mcqs": ai_data["mcqs"]}
    finally:
        cursor.close(); conn.close()

# ── QUIZ ROUTES ──
@app.post("/quiz/submit")
def submit_score(data: ScoreModel, current_user=Depends(get_current_user)):
    conn = get_db()
    cursor = conn.cursor()
    try:
        percentage = round((data.score / data.total_questions) * 100, 2)
        cursor.execute(
            "INSERT INTO quiz_attempts (user_id, doc_id, score, total_questions, percentage, time_taken) VALUES (%s,%s,%s,%s,%s,%s)",
            (current_user["user_id"], data.doc_id, data.score, data.total_questions, percentage, data.time_taken)
        )
        conn.commit()
        return {"message": "Score saved!", "percentage": percentage}
    finally:
        cursor.close(); conn.close()

@app.get("/quiz/scores")
def get_scores(current_user=Depends(get_current_user)):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("""
            SELECT qa.*, u.name, d.filename 
            FROM quiz_attempts qa
            JOIN users u ON qa.user_id = u.id
            JOIN documents d ON qa.doc_id = d.id
            ORDER BY qa.attempted_at DESC LIMIT 50
        """)
        return cursor.fetchall()
    finally:
        cursor.close(); conn.close()

# ── BOOKMARK ROUTES ──
@app.post("/bookmarks")
def add_bookmark(data: BookmarkModel, current_user=Depends(get_current_user)):
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO bookmarks (user_id, doc_id, bookmark_type, content) VALUES (%s,%s,%s,%s)",
            (current_user["user_id"], data.doc_id, data.bookmark_type, data.content)
        )
        conn.commit()
        return {"message": "Bookmarked!", "id": cursor.lastrowid}
    finally:
        cursor.close(); conn.close()

@app.get("/bookmarks")
def get_bookmarks(current_user=Depends(get_current_user)):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT * FROM bookmarks WHERE user_id = %s ORDER BY created_at DESC", (current_user["user_id"],))
        return cursor.fetchall()
    finally:
        cursor.close(); conn.close()

# ── CHAT ROUTE ──
@app.post("/chat")
def chat(data: ChatModel, current_user=Depends(get_current_user)):
    client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
    response = client.messages.create(
        model="claude-sonnet-4-20250514",
        max_tokens=1000,
        system=f"Tum ExamAI Pro ke expert AI agent ho — {data.exam_type} exam specialist. Hindi/Hinglish mein jawab do. Relevant sections, page references include karo.",
        messages=[{"role": "user", "content": data.message}]
    )
    ai_reply = response.content[0].text
    
    # Chat history save karo
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO chat_history (user_id, doc_id, role, message) VALUES (%s,%s,%s,%s)", (current_user["user_id"], data.doc_id, "user", data.message))
        cursor.execute("INSERT INTO chat_history (user_id, doc_id, role, message) VALUES (%s,%s,%s,%s)", (current_user["user_id"], data.doc_id, "ai", ai_reply))
        conn.commit()
    finally:
        cursor.close(); conn.close()
    
    return {"reply": ai_reply}

# ── ADMIN ROUTES ──
@app.get("/admin/users")
def get_all_users(current_user=Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only!")
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT id, name, email, exam_type, role, created_at, last_login FROM users")
        return cursor.fetchall()
    finally:
        cursor.close(); conn.close()

@app.get("/admin/stats")
def get_stats(current_user=Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin only!")
    conn = get_db()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute("SELECT COUNT(*) as total_users FROM users")
        users = cursor.fetchone()
        cursor.execute("SELECT COUNT(*) as total_attempts, AVG(percentage) as avg_score FROM quiz_attempts")
        attempts = cursor.fetchone()
        cursor.execute("SELECT COUNT(*) as total_docs FROM documents")
        docs = cursor.fetchone()
        return {**users, **attempts, **docs}
    finally:
        cursor.close(); conn.close()

# ── START ──
if __name__ == "__main__":
    import uvicorn
    init_db()  # Tables banao
    uvicorn.run(app, host="0.0.0.0", port=8000)