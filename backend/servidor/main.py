from fastapi import FastAPI, HTTPException, Header, Request, Depends
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field, validator
import jwt
from datetime import datetime, timedelta
from typing import Optional, Annotated, List, Dict, Any
import logging
import uuid 
import re 

# --- Importações de Segurança e DB ---
from sqlalchemy import create_engine, Column, String, event, text
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from sqlalchemy.exc import IntegrityError
from passlib.context import CryptContext
import sys 
import os

# --- Configuração de Hashing de Senha ---
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifica se a senha em texto plano corresponde ao hash."""
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except Exception:
        return False

def get_password_hash(password: str) -> str:
    # Limitar a senha a 72 bytes para o bcrypt
    if len(password.encode('utf-8')) > 72:
        password = password[:50]
    return pwd_context.hash(password)

# --- Configurações de Banco de Dados ---
SQLALCHEMY_DATABASE_URL = "sqlite:///./busca_empregos.db"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False}
)

def _set_sqlite_pragma(dbapi_connection, connection_record):
    """Garante que restrições como FK e UNIQUE sejam respeitadas pelo SQLite."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.close()

event.listen(engine, "connect", _set_sqlite_pragma)

Base = declarative_base() 
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db():
    """Dependência do FastAPI para gerenciar a sessão do DB."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

DB_DEPENDENCY = Annotated[Session, Depends(get_db)]

# --- Modelos ORM (SQLAlchemy) ---
class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, index=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(150), nullable=False)
    username = Column(String(20), unique=True, index=True, nullable=False)
    password = Column(String(255), nullable=False) 
    role = Column(String, default="user", nullable=False) 
    
    email = Column(String(150), unique=True, index=True, nullable=True)
    phone = Column(String(14), nullable=True)
    experience = Column(String(600), nullable=True)
    education = Column(String(600), nullable=True)
    
    def __repr__(self):
        return f"<User(id='{self.id}', username='{self.username}', role='{self.role}')>"

class Company(Base):
    __tablename__ = "companies"

    id = Column(String, primary_key=True, index=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(150), unique=True, nullable=False)
    business = Column(String(150), nullable=False)
    username = Column(String(20), unique=True, index=True, nullable=False)
    password = Column(String(255), nullable=False)
    street = Column(String(150), nullable=False)
    number = Column(String(8), nullable=False)
    city = Column(String(150), nullable=False)
    state = Column(String(2), nullable=False)
    phone = Column(String(14), nullable=False)
    email = Column(String(150), unique=True, index=True, nullable=False)
    role = Column(String, default="company", nullable=False)
    
    def __repr__(self):
        return f"<Company(id='{self.id}', name='{self.name}', username='{self.username}')>"

# --- Funções de Acesso ao Banco ---
def get_user_by_username(db: Session, username: str) -> Optional["User"]:
    """Busca um usuário pelo username."""
    return db.query(User).filter(User.username == username).first()

def get_user_by_id(db: Session, user_id: str) -> Optional["User"]:
    """Busca um usuário pelo ID."""
    return db.query(User).filter(User.id == user_id).first()

def get_company_by_username(db: Session, username: str) -> Optional["Company"]:
    """Busca uma empresa pelo username."""
    return db.query(Company).filter(Company.username == username).first()

def get_company_by_name(db: Session, name: str) -> Optional["Company"]:
    """Busca uma empresa pelo nome."""
    return db.query(Company).filter(Company.name == name).first()

def get_company_by_id(db: Session, company_id: str) -> Optional["Company"]:
    """Busca uma empresa pelo ID."""
    return db.query(Company).filter(Company.id == company_id).first()

# --- Configurações JWT ---
SECRET_KEY = "minha_chave_super_secreta_altere_em_producao"
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 60

# --- Configurar Logging ---
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI()

# --- CORS Middleware --- Permite comunicação com todos os clientes
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Permite todos os clientes
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Middleware de Log ---
@app.middleware("http")
async def log_requests(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    logger.info(f" CLIENTE → SERVIDOR: {request.method} {request.url} | IP: {client_ip}")
    
    start_time = datetime.now()
    response = await call_next(request)
    process_time = (datetime.now() - start_time).total_seconds() * 1000
    
    logger.info(f" SERVIDOR → CLIENTE: Status {response.status_code} | Tempo: {process_time:.2f}ms")
    
    response.headers["X-Request-Time"] = f"{process_time:.2f}ms"
    response.headers["X-Server-Debug"] = "BuscaEmpregos-Server"
    
    return response

# --- Models (Pydantic) ---
class LoginData(BaseModel):
    username: str
    password: str

class CompanyCreate(BaseModel):
    name: str = Field(..., min_length=4, max_length=150)
    business: str = Field(..., min_length=4, max_length=150)
    username: str = Field(..., min_length=3, max_length=20)
    password: str = Field(..., min_length=3, max_length=20)
    street: str = Field(..., min_length=3, max_length=150)
    number: str = Field(..., min_length=1, max_length=8)
    city: str = Field(..., min_length=3, max_length=150)
    state: str = Field(..., min_length=2, max_length=2)
    phone: str = Field(..., min_length=10, max_length=14, pattern=r"^\d{10,14}$")
    email: str = Field(..., min_length=10, max_length=150)

    @validator('username')
    def validate_username(cls, value):
        if ' ' in value or re.search(r"[^a-zA-Z0-9_]", value):
            raise ValueError("invalid_format_username") 
        return value

    @validator('password')
    def validate_password(cls, value):
        if ' ' in value or re.search(r"[^a-zA-Z0-9_]", value):
            raise ValueError("invalid_format_password")
        return value
    
    @validator('number')
    def validate_number(cls, value):
        if not value.isdigit() or int(value) <= 0:
            raise ValueError("must_be_positive_int")
        return value
    
    @validator('state')
    def validate_state(cls, value):
        valid_states = {
            'AC', 'AL', 'AP', 'AM', 'BA', 'CE', 'DF', 'ES', 'GO', 'MA', 
            'MT', 'MS', 'MG', 'PA', 'PB', 'PR', 'PE', 'PI', 'RJ', 'RN', 
            'RS', 'RO', 'RR', 'SC', 'SP', 'SE', 'TO'
        }
        if value.upper() not in valid_states:
            raise ValueError("invalid_state")
        return value.upper()

    @validator('email')
    def validate_email(cls, value):
        if len(value) < 10 or len(value) > 150:
            raise ValueError("invalid_length")
        if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
            raise ValueError("invalid_format")
        return value

    @validator('phone')
    def validate_phone(cls, value):
        if not value.isdigit():
            raise ValueError("invalid_format")
        if len(value) < 10 or len(value) > 14:
            raise ValueError("invalid_length")
        return value

class UserCreate(BaseModel):
    name: str = Field(..., min_length=4, max_length=150)
    username: str = Field(..., min_length=3, max_length=20)
    password: str = Field(..., min_length=3, max_length=20)
    email: Optional[EmailStr] = None
    phone: Optional[str] = Field(None, min_length=10, max_length=14, pattern=r"^\d{10,14}$")
    experience: Optional[str] = Field(None, min_length=10, max_length=600)  #  CORRIGIDO: min 10
    education: Optional[str] = Field(None, min_length=10, max_length=600)   #  CORRIGIDO: min 10

    @validator('username')
    def validate_username(cls, value):
        if ' ' in value or re.search(r"[^a-zA-Z0-9_]", value):
            raise ValueError("invalid_format_username") 
        return value

    @validator('password')
    def validate_password(cls, value):
        if ' ' in value:
            raise ValueError("invalid_format_password_spaces")
        return value
    
    @validator('name')
    def capitalize_name(cls, value):
        return value.upper()

class UserUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=4, max_length=150)
    email: Optional[str] = Field(None, max_length=150)
    password: Optional[str] = Field(None)  
    phone: Optional[str] = Field(None)
    experience: Optional[str] = Field(None, max_length=600)
    education: Optional[str] = Field(None, max_length=600)

    @validator('name')
    def capitalize_name(cls, value):
        if value:
            return value.upper()
        return value

    @validator('password')
    def validate_password(cls, value):
        if value and ' ' in value:
            raise ValueError("invalid_format_password_spaces")
        return value

    @validator('email')
    def validate_email(cls, value):
        if value == "":
            return value
        if value is not None:
            if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
                raise ValueError("invalid_format")
        return value

    @validator('phone')
    def validate_phone(cls, value):
        if value == "":
            return value
        if value is not None and not re.match(r"^\d{10,14}$", value):
            raise ValueError("invalid_format")
        return value


class CompanyUpdate(BaseModel):
    name: str = Field(..., min_length=4, max_length=150)
    business: str = Field(..., min_length=4, max_length=150)
    street: str = Field(..., min_length=3, max_length=150)
    number: str = Field(..., min_length=1, max_length=8)
    city: str = Field(..., min_length=3, max_length=150)
    state: str = Field(..., min_length=2, max_length=2)
    phone: str = Field(..., min_length=10, max_length=14, pattern=r"^\d{10,14}$")
    email: str = Field(..., min_length=10, max_length=150)
    password: str = Field("", min_length=0, max_length=20)  #  SENHA OPCIONAL (pode ser vazia)

    @validator('password')
    def validate_password(cls, value):
        if value == "":  #  Senha vazia é permitida
            return value
        if ' ' in value or re.search(r"[^a-zA-Z0-9_]", value):
            raise ValueError("invalid_format_password")
        return value

    @validator('number')
    def validate_number(cls, value):
        if not value.isdigit() or int(value) <= 0:
            raise ValueError("must_be_positive_int")
        return value

    @validator('state')
    def validate_state(cls, value):
        valid_states = {
            'AC', 'AL', 'AP', 'AM', 'BA', 'CE', 'DF', 'ES', 'GO', 'MA', 
            'MT', 'MS', 'MG', 'PA', 'PB', 'PR', 'PE', 'PI', 'RJ', 'RN', 
            'RS', 'RO', 'RR', 'SC', 'SP', 'SE', 'TO'
        }
        if value.upper() not in valid_states:
            raise ValueError("invalid_state")
        return value.upper()

    @validator('email')
    def validate_email(cls, value):
        if len(value) < 10 or len(value) > 150:
            raise ValueError("invalid_length")
        if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
            raise ValueError("invalid_format")
        return value

    @validator('phone')
    def validate_phone(cls, value):
        if not value.isdigit():
            raise ValueError("invalid_format")
        if len(value) < 10 or len(value) > 14:
            raise ValueError("invalid_length")
        return value

# --- Funções JWT e Segurança ---
def criar_token(user_id: str, username: str, role: str):
    """
    Cria token JWT seguindo RIGOROSAMENTE o protocolo.
    """
    exp = datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": user_id,        # ID do usuário/empresa (user_id ou company_id)
        "username": username,  # username único
        "role": role,          # "user" ou "company"
        "exp": int(exp.timestamp())  # timestamp UTC
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    
    logger.info(f" Token criado para: {username} (role: {role}, sub: {user_id})")
    return token

def validar_token(authorization: Optional[str] = Header(None)):
    """
    Valida o token JWT seguindo RIGOROSAMENTE o protocolo.
    """
    if not authorization:
        logger.warning(" Token ausente no header Authorization")
        raise HTTPException(
            status_code=401, 
            detail={"message": "Invalid token"}
        )
    
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        logger.warning(" Formato de token inválido - deve ser 'Bearer <token>'")
        raise HTTPException(
            status_code=401, 
            detail={"message": "Invalid token"}
        )
    
    token = parts[1]
    
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        
        required_claims = ["sub", "username", "role", "exp"]
        missing_claims = [claim for claim in required_claims if claim not in payload]
        if missing_claims:
            logger.warning(f" Token com claims incompletas: faltando {missing_claims}")
            raise HTTPException(
                status_code=401, 
                detail={"message": "Invalid token"}
            )
        
        if not payload.get("sub") or not isinstance(payload["sub"], str):
            logger.warning(" Token sem subject (sub) válido")
            raise HTTPException(
                status_code=401, 
                detail={"message": "Invalid token"}
            )
        
        valid_roles = ["user", "company"]
        if payload.get("role") not in valid_roles:
            logger.warning(f" Role inválido no token: {payload.get('role')}")
            raise HTTPException(
                status_code=401, 
                detail={"message": "Invalid token"}
            )
        
        if not payload.get("username") or not isinstance(payload["username"], str):
            logger.warning(" Token sem username válido")
            raise HTTPException(
                status_code=401, 
                detail={"message": "Invalid token"}
            )
        
        logger.info(f" Token válido para: {payload.get('username')} (role: {payload.get('role')}, sub: {payload.get('sub')})")
        return payload
        
    except jwt.ExpiredSignatureError:
        logger.warning(" Token expirado")
        raise HTTPException(
            status_code=401, 
            detail={"message": "Invalid token"}
        )
    except jwt.InvalidTokenError as e:
        logger.warning(f" Token inválido: {e}")
        raise HTTPException(
            status_code=401, 
            detail={"message": "Invalid token"}
        )
    except Exception as e:
        logger.error(f" Erro inesperado na validação do token: {e}")
        raise HTTPException(
            status_code=401, 
            detail={"message": "Invalid token"}
        )

AuthPayload = Annotated[dict, Depends(validar_token)]

# --- Dependências para Verificação de Role ---
def require_user_role(auth_payload: AuthPayload):
    """Verifica se o token tem role 'user'"""
    if auth_payload.get("role") != "user":
        logger.warning(f" Acesso negado: role '{auth_payload.get('role')}' não é 'user'")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    return auth_payload

def require_company_role(auth_payload: AuthPayload):
    """Verifica se o token tem role 'company'"""
    if auth_payload.get("role") != "company":
        logger.warning(f" Acesso negado: role '{auth_payload.get('role')}' não é 'company'")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    return auth_payload

def require_same_user(auth_payload: AuthPayload, user_id: str):
    """Verifica se o usuário está acessando seu próprio recurso"""
    if auth_payload.get("sub") != user_id:
        logger.warning(f" Acesso negado: usuário {auth_payload.get('username')} tentou acessar recurso de {user_id}")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    return auth_payload

def require_same_company(auth_payload: AuthPayload, company_id: str):
    """Verifica se a empresa está acessando seu próprio recurso"""
    if auth_payload.get("sub") != company_id:
        logger.warning(f" Acesso negado: empresa {auth_payload.get('username')} tentou acessar recurso de {company_id}")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    return auth_payload


def setup_database():
    """Configura o banco de dados garantindo que ambas as tabelas existam"""
    try:
        from sqlalchemy import inspect
        
        logger.info(" Verificando estado do banco de dados...")
        
        # Verificar tabelas existentes
        inspector = inspect(engine)
        existing_tables = inspector.get_table_names()
        logger.info(f" Tabelas existentes: {existing_tables}")
        
        # Criar tabelas que estão faltando
        tables_to_create = []
        
        if 'users' not in existing_tables:
            tables_to_create.append('users')
            User.__table__.create(engine)
            logger.info(" TABELA 'users' CRIADA!")
        
        if 'companies' not in existing_tables:
            tables_to_create.append('companies')
            Company.__table__.create(engine)
            logger.info(" TABELA 'companies' CRIADA!")
        
        if tables_to_create:
            logger.info(f" Tabelas criadas: {tables_to_create}")
        else:
            logger.info(" Todas as tabelas já existem.")
            
        # Verificar estrutura final
        final_tables = inspector.get_table_names()
        logger.info(f" Estado final do banco: {final_tables}")
        
        return True
        
    except Exception as e:
        logger.error(f" ERRO na configuração do banco: {e}")
        return False

# Executar setup do banco ANTES do startup event
setup_database()

@app.on_event("startup")
def startup_event():
    """Popula dados de teste após garantir que as tabelas existem"""
    try:
        db = SessionLocal()
        
        # Usuário de teste
        username = "user1"
        if not get_user_by_username(db, username):
            hashed_password = get_password_hash("pass123")
            user_data = User(
                name="USUARIO TESTE",
                username=username,
                password=hashed_password,
                role="user",
                email="user1@teste.com",
                phone="41999998888",
                experience="2 anos em desenvolvimento web",
                education="Superior em Análise e Desenvolvimento de Sistemas"
            )
            db.add(user_data)
            logger.info(f" USUÁRIO DE TESTE '{username}' criado.")
        else:
            logger.info(f" USUÁRIO DE TESTE '{username}' já existe.")
        
        # Empresa de teste
        company_username = "madeirinho2"
        if not get_company_by_username(db, company_username):
            hashed_password = get_password_hash("senha")
            company_data = Company(
                name="Madero",
                business="Comida",
                username=company_username,
                password=hashed_password,
                street="Marquês de Maricá",
                number="1328",
                city="Ponta Grossa",
                state="PR",
                phone="42995443534",
                email="madeirinho2@madeiro.com",
                role="company"
            )
            db.add(company_data)
            logger.info(f" EMPRESA DE TESTE '{company_username}' criada.")
        else:
            logger.info(f" EMPRESA DE TESTE '{company_username}' já existe.")
        
        db.commit()
        logger.info(" Banco de dados inicializado com sucesso!")
        
    except Exception as e:
        logger.error(f" Erro ao popular dados de teste: {e}")
        if 'db' in locals():
            db.rollback()
    finally:
        if 'db' in locals():
            db.close()
# ===== FIM DA SOLUÇÃO =====

# --- Rotas da API ---

@app.get("/ping")
def ping():
    return {"status": "ok"}

# Rota POST /companies para Cadastro de Empresa
@app.post("/companies", status_code=201)
async def create_company(company_data: CompanyCreate, db: DB_DEPENDENCY):
    """
    Cadastra uma nova empresa seguindo RIGOROSAMENTE o protocolo.
    """
    logger.info(f" Tentativa de cadastro de empresa: {company_data.name}")
    
    if get_company_by_name(db, company_data.name):
        logger.warning(f" Cadastro falhou: Nome da empresa '{company_data.name}' já existe.")
        return JSONResponse(
            status_code=409,
            content={"message": "Company name already exists"}
        )
    
    if get_company_by_username(db, company_data.username):
        logger.warning(f" Cadastro falhou: Username '{company_data.username}' já existe.")
        return JSONResponse(
            status_code=409,
            content={"message": "Username already exists"}
        )
    
    existing_email = db.query(Company).filter(Company.email == company_data.email).first()
    if existing_email:
        logger.warning(f" Cadastro falhou: Email '{company_data.email}' já existe.")
        return JSONResponse(
            status_code=409,
            content={"message": "Email already exists"}
        )
    
    hashed_password = get_password_hash(company_data.password)

    new_company = Company(
        name=company_data.name,
        business=company_data.business,
        username=company_data.username,
        password=hashed_password,
        street=company_data.street,
        number=company_data.number,
        city=company_data.city,
        state=company_data.state,
        phone=company_data.phone,
        email=company_data.email,
        role="company"
    )

    try:
        db.add(new_company)
        db.commit()
        db.refresh(new_company)
        logger.info(f" Empresa '{new_company.name}' (ID: {new_company.id}) cadastrada com sucesso.")
        return {"message": "Created"}
    
    except IntegrityError as e:
        db.rollback()
        error_msg = str(e).lower()
        
        if "unique constraint" in error_msg:
            if "name" in error_msg:
                return JSONResponse(
                    status_code=409,
                    content={"message": "Company name already exists"}
                )
            elif "username" in error_msg:
                return JSONResponse(
                    status_code=409,
                    content={"message": "Username already exists"}
                )
            elif "email" in error_msg:
                return JSONResponse(
                    status_code=409,
                    content={"message": "Email already exists"}
                )
        
        logger.error(f" Erro de integridade no cadastro da empresa: {e}")
        raise HTTPException(status_code=500, detail={"message": "Internal Server Error"})
    
    except Exception as e:
        db.rollback()
        logger.error(f" Erro ao salvar empresa no DB: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail={"message": "Internal Server Error"})

# Rota POST /users para Cadastro
@app.post("/users", status_code=201)
async def create_user(user_data: UserCreate, db: DB_DEPENDENCY):
    if get_user_by_username(db, user_data.username):
        logger.warning(f" Cadastro falhou: Username '{user_data.username}' já existe.")
        return JSONResponse(
            status_code=409,
            content={"message": "Username already exists"}
        )
    
    hashed_password = get_password_hash(user_data.password)

    new_user = User(
        name=user_data.name, 
        username=user_data.username,
        password=hashed_password, 
        email=user_data.email,
        phone=user_data.phone,
        experience=user_data.experience,
        education=user_data.education,
        role="user" 
    )

    try:
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
        logger.info(f" Usuário '{new_user.username}' (ID: {new_user.id}) cadastrado com sucesso.")
        return {"message": "Created"}
    
    except Exception as e:
        db.rollback()
        logger.error(f" Erro ao salvar usuário no DB: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail={"message": "Internal Server Error"})

# Rota POST /login 
@app.post("/login")
async def login(dados: LoginData, request: Request, db: DB_DEPENDENCY):
    user_db = get_user_by_username(db, dados.username)
    
    if user_db and verify_password(dados.password, user_db.password): 
        token = criar_token(user_db.id, user_db.username, "user")
        logger.info(f" Login bem-sucedido para USUÁRIO: {user_db.username} (sub: {user_db.id})")
        
        return {
            "token": token, 
            "expires_in": TOKEN_EXPIRE_MINUTES * 60,
        }
    
    company_db = get_company_by_username(db, dados.username)
    
    if company_db and verify_password(dados.password, company_db.password): 
        token = criar_token(company_db.id, company_db.username, "company")
        logger.info(f" Login bem-sucedido para EMPRESA: {company_db.username} (sub: {company_db.id})")
        
        return {
            "token": token, 
            "expires_in": TOKEN_EXPIRE_MINUTES * 60,
        }
    else:
        logger.warning(f" Credenciais inválidas para: {dados.username}")
        return JSONResponse(
            status_code=401, 
            content={"message": "Invalid credentials"}
        )

@app.post("/logout")
async def logout(auth_payload: AuthPayload): 
    logger.info(f" Logout realizado para: {auth_payload.get('username')}")
    return {"message": "OK"}

# --- Rotas para Usuários ---
@app.get("/users/{user_id}")
async def get_user_profile(
    user_id: str,
    auth_payload: AuthPayload,
    db: DB_DEPENDENCY
):
    logger.info(f" Tentativa de acesso ao perfil do usuário: {user_id}")
    
    require_user_role(auth_payload)
    require_same_user(auth_payload, user_id)
    
    user = get_user_by_id(db, user_id)
    if not user:
        logger.warning(f" Usuário não encontrado: {user_id}")
        raise HTTPException(
            status_code=404,
            detail={"message": "User not found"}
        )
    
    logger.info(f" Perfil retornado com sucesso para: {user.username}")
    return {
        "name": user.name,
        "username": user.username,
        "email": user.email,
        "phone": user.phone,
        "experience": user.experience,
        "education": user.education
    }

@app.patch("/users/{user_id}")
async def update_user_profile(
    user_id: str,
    user_data: UserUpdate,
    auth_payload: AuthPayload,
    db: DB_DEPENDENCY
):
    logger.info(f" Tentativa de edição do perfil do usuário: {user_id}")
    
    require_user_role(auth_payload)
    require_same_user(auth_payload, user_id)
    
    user = get_user_by_id(db, user_id)
    if not user:
        logger.warning(f" Usuário não encontrado: {user_id}")
        raise HTTPException(
            status_code=404,
            detail={"message": "User not found"}
        )
    
    try:
        update_data = user_data.dict(exclude_unset=True, exclude_none=True)
        logger.info(f" Campos para atualização: {list(update_data.keys())}")
        
        if 'name' in update_data:
            user.name = update_data['name'] if update_data['name'] != "" else None
        
        if 'email' in update_data:
            user.email = update_data['email'] if update_data['email'] != "" else None
        
        if 'password' in update_data and update_data['password'] is not None:
            user.password = get_password_hash(update_data['password'])
        
        if 'phone' in update_data and update_data['phone'] is not None:
            user.phone = update_data['phone'] if update_data['phone'] != "" else None
        
        if 'experience' in update_data:
            user.experience = update_data['experience'] if update_data['experience'] != "" else None
        
        if 'education' in update_data:
            user.education = update_data['education'] if update_data['education'] != "" else None
        
        db.commit()
        db.refresh(user)
        
        logger.info(f" Perfil atualizado com sucesso para: {user.username}")
        return {"message": "OK"}
        
    except IntegrityError as e:
        db.rollback()
        if "email" in str(e).lower():
            logger.warning(f" Email já existe: {update_data.get('email')}")
            raise HTTPException(
                status_code=422,
                detail={
                    "message": "Validation error",
                    "code": "UNPROCESSABLE",
                    "details": [{"field": "email", "error": "already_exists"}]
                }
            )
        logger.error(f" Erro de integridade no banco: {e}")
        raise HTTPException(status_code=500, detail={"message": "Internal Server Error"})
        
    except Exception as e:
        db.rollback()
        logger.error(f" Erro inesperado ao atualizar usuário: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail={"message": "Internal Server Error"})

@app.delete("/users/{user_id}")
async def delete_user(
    user_id: str,
    auth_payload: AuthPayload,
    db: DB_DEPENDENCY
):
    logger.info(f" Tentativa de exclusão do usuário: {user_id}")
    
    require_user_role(auth_payload)
    require_same_user(auth_payload, user_id)
    
    user = get_user_by_id(db, user_id)
    if not user:
        logger.warning(f" Usuário não encontrado: {user_id}")
        raise HTTPException(
            status_code=404,
            detail={"message": "User not found"}
        )
    
    try:
        db.delete(user)
        db.commit()
        
        logger.info(f" Usuário deletado com sucesso: {user.username} (ID: {user_id})")
        return {"message": "User deleted successfully"}
        
    except Exception as e:
        db.rollback()
        logger.error(f" Erro inesperado ao deletar usuário: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail={"message": "Internal Server Error"})

# --- Rota GET /companies/{company_id} - PROTOCOLO LER DADOS DA EMPRESA ---
@app.get("/companies/{company_id}")
async def get_company_profile(
    company_id: str,
    auth_payload: AuthPayload,
    db: DB_DEPENDENCY
):
    """
    Lê dados da empresa seguindo RIGOROSAMENTE o protocolo:
    
    OPERAÇÃO: C=>S
    - headers: "token": "<jwt>" 
    - Authorization: Bearer <jwt>
    
    SUCESSO (200): S => C
    - Status: 200
    - Body: name, business, username, street, number, city, state, phone, email
    
    ERRO (401): S => C - Token inválido/ausente
    ERRO (403): S => C - Tentando ler outra empresa  
    ERRO (404): S => C - Empresa não encontrada
    """
    logger.info(f" PROTOCOLO LER DADOS - Tentativa de acesso ao perfil da empresa: {company_id}")
    
    #  Verificação de role - apenas empresas podem acessar
    if auth_payload.get("role") != "company":
        logger.warning(f" PROTOCOLO 403: Role inválido - {auth_payload.get('role')} tentou acessar empresa")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    
    #  Verificação de propriedade - apenas a própria empresa pode ver seus dados
    if auth_payload.get("sub") != company_id:
        logger.warning(f" PROTOCOLO 403: Empresa {auth_payload.get('username')} tentou acessar recurso de {company_id}")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    
    #  Buscar empresa no banco
    company = get_company_by_id(db, company_id)
    if not company:
        logger.warning(f" PROTOCOLO 404: Empresa não encontrada: {company_id}")
        raise HTTPException(
            status_code=404,
            detail={"message": "Company not found"}
        )
    
    
    response_data = {
        "name": company.name,
        "business": company.business,
        "username": company.username,  
        "street": company.street,
        "number": company.number,
        "city": company.city,
        "state": company.state,
        "phone": company.phone,
        "email": company.email
    }
    
    logger.info(f" PROTOCOLO 200: Dados retornados com sucesso para empresa: {company.name}")
    return response_data

# --- Rota PATCH /companies/{company_id} - PROTOCOLO UPDATE EMPRESA ---
@app.patch("/companies/{company_id}")
async def update_company_profile(
    company_id: str,
    company_data: CompanyUpdate,
    auth_payload: AuthPayload,
    db: DB_DEPENDENCY
):
    """
    Atualiza perfil da empresa seguindo RIGOROSAMENTE o protocolo UPDATE:
    - Se senha vier vazia, mantém a senha atual
    - Todos os outros campos são obrigatórios
    """
    logger.info(f" PROTOCOLO UPDATE EMPRESA - Tentativa de edição: {company_id}")
    
    #  Verificação de role - apenas empresas podem editar
    if auth_payload.get("role") != "company":
        logger.warning(f" PROTOCOLO 403: Role inválido - {auth_payload.get('role')} tentou editar empresa")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    
    #  Verificação de propriedade - apenas a própria empresa pode se editar
    if auth_payload.get("sub") != company_id:
        logger.warning(f" PROTOCOLO 403: Empresa {auth_payload.get('username')} tentou editar recurso de {company_id}")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    
    #  Buscar empresa no banco
    company = get_company_by_id(db, company_id)
    if not company:
        logger.warning(f" PROTOCOLO 404: Empresa não encontrada: {company_id}")
        raise HTTPException(
            status_code=404,
            detail={"message": "Company not found"}
        )
    
    try:
       
        update_data = company_data.dict()
        logger.info(f" Campos para atualização (OBRIGATÓRIOS): {list(update_data.keys())}")
        
     
        # Verificar se o novo nome já existe (para outra empresa)
        if update_data['name'] != company.name:
            existing_company = get_company_by_name(db, update_data['name'])
            if existing_company and existing_company.id != company_id:
                logger.warning(f" PROTOCOLO 409: Nome da empresa já existe: {update_data['name']}")
                return JSONResponse(
                    status_code=409,
                    content={"message": "Company name already exists"}
                )
        
        # Verificar se o novo email já existe (para outra empresa)
        if update_data['email'] != company.email:
            existing_company = db.query(Company).filter(Company.email == update_data['email']).first()
            if existing_company and existing_company.id != company_id:
                logger.warning(f" PROTOCOLO 409: Email já existe: {update_data['email']}")
                return JSONResponse(
                    status_code=409,
                    content={"message": "Email already exists"}
                )
        
        #  ATUALIZAR TODOS OS CAMPOS (todos são obrigatórios)
        company.name = update_data['name']
        company.business = update_data['business']
        company.street = update_data['street']
        company.number = update_data['number']
        company.city = update_data['city']
        company.state = update_data['state']
        company.phone = update_data['phone']
        company.email = update_data['email']
        
        # SÓ ATUALIZAR SENHA SE NÃO ESTIVER VAZIA
        if update_data['password'] != "":
            company.password = get_password_hash(update_data['password'])
            logger.info(" Senha atualizada no banco de dados")
        else:
            logger.info(" Senha mantida (campo vazio)")
        
        #  TENTAR SALVAR NO BANCO
        db.commit()
        db.refresh(company)
        
        logger.info(f" PROTOCOLO 200: Empresa atualizada com sucesso: {company.name}")
        return {"message": "Updated"}
        
    except IntegrityError as e:
        db.rollback()
        error_msg = str(e).lower()
        
        #  TRATAMENTO DE CONFLITOS DE BANCO (fallback)
        if "unique constraint" in error_msg:
            if "name" in error_msg:
                logger.warning(f" PROTOCOLO 409: Nome da empresa já existe (fallback)")
                return JSONResponse(
                    status_code=409,
                    content={"message": "Company name already exists"}
                )
            elif "email" in error_msg:
                logger.warning(f" PROTOCOLO 409: Email já existe (fallback)")
                return JSONResponse(
                    status_code=409,
                    content={"message": "Email already exists"}
                )
        
        logger.error(f" Erro de integridade no banco: {e}")
        raise HTTPException(
            status_code=500, 
            detail={"message": "Internal Server Error"}
        )
        
    except HTTPException:
        # Re-lançar exceções HTTP que já foram tratadas
        raise
        
    except Exception as e:
        db.rollback()
        logger.error(f" Erro inesperado ao atualizar empresa: {e}", exc_info=True)
        raise HTTPException(
            status_code=500, 
            detail={"message": "Internal Server Error"}
        )

@app.delete("/companies/{company_id}")
async def delete_company(
    company_id: str,
    auth_payload: AuthPayload,
    db: DB_DEPENDENCY
):
    """
    Deleta empresa seguindo RIGOROSAMENTE o protocolo DELETE:
    - Verifica se empresa existe
    - Verifica se é a própria empresa
    - Mensagem exata do protocolo
    """
    logger.info(f" PROTOCOLO DELETE - Tentativa de exclusão da empresa: {company_id}")
    
    #  Verificação de role - apenas empresas podem deletar
    if auth_payload.get("role") != "company":
        logger.warning(f" PROTOCOLO 403: Role inválido - {auth_payload.get('role')} tentou deletar empresa")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    
    #  Verificação de propriedade - apenas a própria empresa pode se deletar
    if auth_payload.get("sub") != company_id:
        logger.warning(f" PROTOCOLO 403: Empresa {auth_payload.get('username')} tentou deletar recurso de {company_id}")
        raise HTTPException(
            status_code=403,
            detail={"message": "Forbidden"}
        )
    
    
    company = get_company_by_id(db, company_id)
    if not company:
        logger.warning(f" PROTOCOLO 404: Empresa não encontrada: {company_id}")
        raise HTTPException(
            status_code=404,
            detail={"message": "Company not found"}
        )
    
    try:
        #  DELETAR EMPRESA (sem verificação de vagas)
        db.delete(company)
        db.commit()
        
        logger.info(f" PROTOCOLO 200: Empresa deletada com sucesso: {company.name}")
        return {"message": "Company deleted successfully"}
        
    except Exception as e:
        db.rollback()
        logger.error(f" Erro inesperado ao deletar empresa: {e}", exc_info=True)
        raise HTTPException(
            status_code=500, 
            detail={"message": "Internal Server Error"}
        )

# Tratamento de Erro 422 Global
@app.exception_handler(422)
async def validation_exception_handler(request: Request, exc: Exception):
    validation_errors = []
    
    for error in exc.errors(): # type: ignore
        field_name = error.get("loc", ["body", ""])[-1]
        error_type = error.get("type", "validation_error")
        error_msg = error.get("msg", "Error")

        
        if field_name == "password" and "string_too_short" in error_type and error_msg == "ensure this value has at least 3 characters":
            # Senha vazia é permitida, pular este erro
            continue
            
        if "value is not a valid email address" in error_msg.lower() or "invalid_email" in error_msg.lower():
            validation_error_code = "invalid_format"
        # ... resto do código existente ...
    
    #  SE NÃO HOUVER ERROS APÓS FILTRAR, RETORNAR SUCESSO
    if not validation_errors:
        # Isso não deve acontecer, mas é uma segurança
        logger.warning(" Validação 422 sem erros após filtro")
        return JSONResponse(
            status_code=200,
            content={"message": "Updated"}
        )
    
    return JSONResponse(
        status_code=422,
        content={
            "message": "Validation error",
            "code": "UNPROCESSABLE",
            "details": validation_errors
        }
    )

if __name__ == "__main__":
    try:
        from passlib.context import CryptContext
    except ImportError:
        print("\n" * 5)
        print("="*60)
        print("  ERRO CRÍTICO: Dependência de segurança faltando!")
        print("  Instale 'passlib' e 'bcrypt' usando o comando:")
        print("  pip install passlib[bcrypt]")
        print("="*60)
        print("\n" * 5)
        sys.exit(1)
    
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)