
from sqlalchemy.orm import Session
from typing import Optional
from models import User 
from passlib.context import CryptContext
import uuid # Para o ID único (sub do JWT)

# Configuração de Hashing de Senha
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Função para verificação de senha (usada em authenticate_user)
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

# Função para criar o HASH da senha (usada em create_user)
def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

# 1. Função para buscar usuário por username (útil para verificar unicidade)
def get_user_by_username(db: Session, username: str) -> Optional[User]:
    return db.query(User).filter(User.username == username).first()

# 2. Função de Criação (CRUD - Create)
def create_user(
    db: Session, 
    name: str, 
    username: str, 
    password: str, 
    email: Optional[str] = None,
    phone: Optional[str] = None,
    experience: Optional[str] = None,
    education: Optional[str] = None,
):
    # 1. Hashing da Senha
    hashed_password = get_password_hash(password)
    
    # 2. Cria o objeto ORM com todos os dados
    db_user = User(
        id=str(uuid.uuid4()), # Gera um ID único (UUID) para o 'sub' do JWT
        name=name,
        username=username, 
        password=hashed_password, 
        role="user", # Define o papel padrão
        email=email,
        phone=phone,
        experience=experience,
        education=education,
    )
    
    # 3. Persistência
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

# 3. Função de Autenticação (Login)
def authenticate_user(db: Session, username: str, password: str) -> Optional[User]:
    # 1. Busca o usuário pelo username
    user = db.query(User).filter(User.username == username).first()
    
    if not user:
        return None # Retorna None se o usuário não existir
    
    # 2. Verifica a senha (usando o HASH armazenado)
    if not verify_password(password, user.password):
        return None # Retorna None se a senha não for válida
        
    return user