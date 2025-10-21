from fastapi import FastAPI, HTTPException, Depends, status, Response, Request
from pydantic import BaseModel
from typing import Dict
import uuid

app = FastAPI(
    title="Cookie Authentication API",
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

# "База данных" пользователей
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

# Хранилище сессий
sessions: Dict[str, str] = {}

# Зависимость для проверки аутентификации
def get_current_user(request: Request):
    session_token = request.cookies.get("session_token")
    
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized"
        )
    
    username = sessions.get(session_token)
    if not username:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized"
        )
    
    return username

# 1. Маршрут входа в систему
@app.post("/login")
async def login(response: Response, login_data: LoginRequest):
    """
    Аутентификация пользователя
    
    Принимает username и password, устанавливает session_token cookie
    """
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
        secure=True,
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
    """
    Получение профиля пользователя
    
    Требует валидный session_token cookie
    """
    user_data = users_db.get(current_user)
    
    return UserProfile(
        username=current_user,
        email=user_data["email"],
        full_name=user_data["full_name"]
    )

# 3. Выход из системы
@app.post("/logout")
async def logout(response: Response, request: Request):
    """
    Выход из системы
    
    Удаляет session_token cookie и сессию
    """
    session_token = request.cookies.get("session_token")
    
    if session_token and session_token in sessions:
        del sessions[session_token]
    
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