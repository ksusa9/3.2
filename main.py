from fastapi import FastAPI, HTTPException, Depends, status, Response, Request
from pydantic import BaseModel
from typing import Optional, Dict
import uuid
import secrets

app = FastAPI(
    title="Cookie Auth API",
    description="API с аутентификацией на основе cookies",
    version="1.0.0"
)

# Модели данных
class LoginRequest(BaseModel):
    username: str
    password: str

class UserProfile(BaseModel):
    username: str
    email: str
    full_name: str

# "База данных" пользователей (в реальном приложении используйте настоящую БД)
users_db = {
    "user123": {
        "password": "password123",
        "email": "user123@example.com",
        "full_name": "John Doe"
    },
    "alice": {
        "password": "alicepass",
        "email": "alice@example.com", 
        "full_name": "Alice Smith"
    }
}

# Хранилище сессий (в реальном приложении используйте Redis или БД)
sessions: Dict[str, str] = {}

# Зависимость для проверки аутентификации
def get_current_user(request: Request):
    session_token = request.cookies.get("session_token")
    
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated"
        )
    
    username = sessions.get(session_token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token"
        )
    
    return username

# 1. Маршрут входа в систему
@app.post("/login")
async def login(response: Response, login_data: LoginRequest):
    # Проверка учетных данных
    user_data = users_db.get(login_data.username)
    
    if not user_data or user_data["password"] != login_data.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )
    
    # Генерация уникального session token
    session_token = str(uuid.uuid4())
    sessions[session_token] = login_data.username
    
    # Установка безопасного HTTP-only cookie
    response.set_cookie(
        key="session_token",
        value=session_token,
        httponly=True,
        secure=True,  # В продакшене должно быть True (требует HTTPS)
        samesite="lax",
        max_age=3600  # 1 час
    )
    
    return {
        "message": "Login successful",
        "username": login_data.username
    }

# 2. Защищенный маршрут профиля пользователя
@app.get("/user")
async def get_user_profile(current_user: str = Depends(get_current_user)):
    user_data = users_db.get(current_user)
    
    if not user_data:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    return UserProfile(
        username=current_user,
        email=user_data["email"],
        full_name=user_data["full_name"]
    )

# 3. Выход из системы
@app.post("/logout")
async def logout(response: Response, current_user: str = Depends(get_current_user)):
    # Находим и удаляем сессию
    session_token_to_delete = None
    for token, username in sessions.items():
        if username == current_user:
            session_token_to_delete = token
            break
    
    if session_token_to_delete:
        del sessions[session_token_to_delete]
    
    # Удаляем cookie
    response.delete_cookie("session_token")
    
    return {"message": "Logout successful"}

@app.get("/")
async def root():
    return {"message": "Cookie Authentication API"}

# Запуск приложения
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)