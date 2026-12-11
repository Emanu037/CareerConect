from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field, validator
import requests
import logging
import json
import re
from typing import Optional, Dict, Any
import uuid
import base64
import json

# Configuração de logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="CareerConnect Client")

# CORS para permitir comunicação com qualquer servidor
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Estado do cliente
class ClientState:
    def __init__(self):
        self.servidor_base = ""
        self.token = ""
        self.user_id = ""
        self.username = ""
        self.role = ""

client_state = ClientState()

# Função para decodificar JWT
def decodificar_jwt(token: str) -> dict:
    """Decodifica JWT token para extrair payload (sem validação)"""
    try:
        parts = token.split('.')
        if len(parts) != 3:
            return {}
        
        payload = parts[1]
        # Adicionar padding para base64
        padding = 4 - len(payload) % 4
        if padding != 4:
            payload += '=' * padding
        
        decoded_bytes = base64.b64decode(payload)
        return json.loads(decoded_bytes)
    except Exception as e:
        logger.error(f"Erro ao decodificar JWT: {e}")
        return {}

def validar_dados_empresa(dados: dict) -> bool:
    """Valida se os dados da empresa seguem o formato esperado do protocolo"""
    campos_obrigatorios = [
        "name", "business", "username", "street", 
        "number", "city", "state", "phone", "email"
    ]
    
    for campo in campos_obrigatorios:
        if campo not in dados:
            logger.error(f"Campo obrigatório faltando: {campo}")
            return False
    
    # Validações específicas
    if len(dados.get("state", "")) != 2:
        logger.error("Estado deve ter 2 caracteres")
        return False
        
    if not dados.get("phone", "").isdigit() or len(dados["phone"]) < 10:
        logger.error("Telefone inválido")
        return False
        
    return True

def formatar_erro_validacao(errors: list) -> dict:
    """Formata erros de validação conforme protocolo"""
    return {
        "message": "Validation error",
        "code": "UNPROCESSABLE",
        "details": errors
    }

def validar_atualizacao_empresa(dados: dict) -> Dict[str, Any]:
    """
    Valida dados de atualização da empresa conforme protocolo
    Retorna dict com erros de validação formatados
    """
    errors = []
    
    # Validar campos opcionais se fornecidos
    if 'name' in dados and dados['name']:
        if len(dados['name']) < 4 or len(dados['name']) > 150:
            errors.append({"field": "name", "error": "invalid_length"})
    
    if 'business' in dados and dados['business']:
        if len(dados['business']) < 4 or len(dados['business']) > 150:
            errors.append({"field": "business", "error": "invalid_length"})
    
    if 'street' in dados and dados['street']:
        if len(dados['street']) < 3 or len(dados['street']) > 150:
            errors.append({"field": "street", "error": "invalid_length"})
    
    if 'number' in dados and dados['number']:
        if not dados['number'].isdigit() or int(dados['number']) <= 0:
            errors.append({"field": "number", "error": "must_be_positive_int"})
        elif len(dados['number']) > 8:
            errors.append({"field": "number", "error": "invalid_length"})
    
    if 'city' in dados and dados['city']:
        if len(dados['city']) < 3 or len(dados['city']) > 150:
            errors.append({"field": "city", "error": "invalid_length"})
    
    if 'state' in dados and dados['state']:
        valid_states = {
            'AC', 'AL', 'AP', 'AM', 'BA', 'CE', 'DF', 'ES', 'GO', 'MA', 
            'MT', 'MS', 'MG', 'PA', 'PB', 'PR', 'PE', 'PI', 'RJ', 'RN', 
            'RS', 'RO', 'RR', 'SC', 'SP', 'SE', 'TO'
        }
        if dados['state'].upper() not in valid_states:
            errors.append({"field": "state", "error": "invalid_state"})
    
    if 'phone' in dados and dados['phone']:
        if not dados['phone'].isdigit():
            errors.append({"field": "phone", "error": "invalid_format"})
        elif len(dados['phone']) < 10 or len(dados['phone']) > 14:
            errors.append({"field": "phone", "error": "invalid_length"})
    
    if 'email' in dados and dados['email']:
        if len(dados['email']) < 10 or len(dados['email']) > 150:
            errors.append({"field": "email", "error": "invalid_length"})
        elif not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', dados['email']):
            errors.append({"field": "email", "error": "invalid_format"})
    
    if 'password' in dados and dados['password']:
        if len(dados['password']) < 3 or len(dados['password']) > 20:
            errors.append({"field": "password", "error": "invalid_length"})
        elif ' ' in dados['password'] or re.search(r"[^a-zA-Z0-9_]", dados['password']):
            errors.append({"field": "password", "error": "invalid_format"})
    
    return errors

# Models para validação
class LoginData(BaseModel):
    username: str
    password: str

class UserCreate(BaseModel):
    name: str = Field(..., min_length=4, max_length=150)
    username: str = Field(..., min_length=3, max_length=20)
    password: str = Field(..., min_length=3, max_length=20)
    email: Optional[EmailStr] = None
    phone: Optional[str] = Field(None, min_length=10, max_length=14, pattern=r"^\d{10,14}$")
    experience: Optional[str] = Field(None, min_length=10, max_length=600)
    education: Optional[str] = Field(None, min_length=10, max_length=600)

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

# Model para cadastro de empresa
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

class UserUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=4, max_length=150)
    email: Optional[str] = Field(None)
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
            return ""
        if value is not None and value != "":
            if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', value):
                raise ValueError("invalid_format")
        return value

    @validator('phone')
    def validate_phone(cls, value):
        if value == "":
            return ""
        if value is not None and value != "":
            if not re.match(r"^\d{10,14}$", value):
                raise ValueError("invalid_format")
        return value

    @validator('experience', 'education')
    def validate_optional_fields(cls, value):
        if value == "":
            return ""
        return value

# Model para atualização de empresa 
class CompanyUpdate(BaseModel):
    name: str = Field(..., min_length=4, max_length=150)
    business: str = Field(..., min_length=4, max_length=150)  
    street: str = Field(..., min_length=3, max_length=150)
    number: str = Field(..., min_length=1, max_length=8)
    city: str = Field(..., min_length=3, max_length=150)
    state: str = Field(..., min_length=2, max_length=2)
    phone: str = Field(..., min_length=10, max_length=14, pattern=r"^\d{10,14}$")
    email: str = Field(..., min_length=10, max_length=150)
    password: str = Field("", min_length=0, max_length=20)  #  Senha opcional (pode ser vazia)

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

# Funções de comunicação com servidor
async def fazer_requisicao_servidor(method: str, endpoint: str, data: dict = None):
    """Faz requisição para o servidor atual - COM LOGS DETALHADOS PARA DEBUG"""
    if not client_state.servidor_base:
        raise HTTPException(status_code=400, detail={"message": "Nenhum servidor configurado"})
    
    url = f"{client_state.servidor_base}{endpoint}"
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "CareerConnect-Client/1.0"
    }
    
    if client_state.token:
        headers["Authorization"] = f"Bearer {client_state.token}"
    
    try:
        logger.info(f"🟢 CLIENTE → SERVIDOR: {method} {endpoint}")
        logger.info(f"🔑 Token presente: {bool(client_state.token)}")
        logger.info(f"👤 User ID: {client_state.user_id}")
        logger.info(f"🎭 Role: {client_state.role}")
        if data:
            logger.info(f" Dados enviados: {data}")
        
        if method == "GET":
            response = requests.get(url, headers=headers, timeout=10)
        elif method == "POST":
            response = requests.post(url, json=data, headers=headers, timeout=10)
        elif method == "PATCH":
            response = requests.patch(url, json=data, headers=headers, timeout=10)
        elif method == "DELETE":
            response = requests.delete(url, headers=headers, timeout=10)
        else:
            raise ValueError(f"Método {method} não suportado")
        
        logger.info(f" SERVIDOR → CLIENTE: Status {response.status_code}")
        
        try:
            response_data = response.json()
            logger.info(f" Body resposta: {response_data}")
        except:
            response_data = response.text
            logger.info(f" Body resposta (text): {response_data}")
            
        return response.status_code, response_data
        
    except requests.exceptions.RequestException as e:
        logger.error(f" Erro de comunicação com servidor: {e}")
        raise HTTPException(status_code=503, detail={"message": f"Erro de comunicação com servidor: {e}"})

# Rotas da API do cliente
@app.post("/api/conexao")
async def conectar_servidor(config: dict):
    """Configura o servidor alvo"""
    ip = config.get("ip", "127.0.0.1")
    porta = config.get("porta", "8000")
    client_state.servidor_base = f"http://{ip}:{porta}"
    
    return {"message": "Servidor configurado", "servidor": client_state.servidor_base}

@app.post("/api/login")
async def login(dados: LoginData):
    """Faz login no servidor - SEGUINDO PROTOCOLO RIGOROSAMENTE"""
    status, resposta = await fazer_requisicao_servidor("POST", "/login", dados.dict())
    
    if status == 200:
        client_state.token = resposta.get("token")
        
        #  DECODIFICA JWT para obter user_id, username e role
        payload = decodificar_jwt(client_state.token)
        client_state.user_id = payload.get("sub", "")
        client_state.username = payload.get("username", "")
        client_state.role = payload.get("role", "")
        
        return resposta
    else:
        raise HTTPException(status_code=status, detail=resposta)

@app.post("/api/logout")
async def logout():
    """Faz logout no servidor - SEGUINDO PROTOCOLO RIGOROSAMENTE"""
    status, resposta = await fazer_requisicao_servidor("POST", "/logout")
    
    #  Só limpa estado se logout for bem-sucedido no servidor
    if status == 200:
        # Limpa estado do cliente apenas após confirmação do servidor
        client_state.token = ""
        client_state.user_id = ""
        client_state.username = ""
        client_state.role = ""
        return {"message": "OK"}  
    else:
        #  Se o servidor não confirmar, mantém estado e repassa erro
        raise HTTPException(status_code=status, detail=resposta)

#  ROTA: Cadastro de usuário
@app.post("/api/users")
async def create_user(usuario: UserCreate):
    """Cadastra usuário no servidor"""
    status, resposta = await fazer_requisicao_servidor("POST", "/users", usuario.dict())
    
    if status == 201:
        return {"message": "Created"}
    else:
        if status == 422:
            raise HTTPException(status_code=422, detail=formatar_erro_validacao(resposta.get("details", [])))
        raise HTTPException(status_code=status, detail=resposta)

#  ROTA: Cadastro de empresa - CORRETO CONFORME PROTOCOLO
@app.post("/api/companies")
async def create_company(empresa: CompanyCreate):
    """Cadastra empresa no servidor - SEGUINDO PROTOCOLO RIGOROSAMENTE"""
    status, resposta = await fazer_requisicao_servidor("POST", "/companies", empresa.dict())
    
    if status == 201:
        return {"message": "Created"}  
    else:
        if status == 422:
            raise HTTPException(status_code=422, detail=formatar_erro_validacao(resposta.get("details", [])))
        raise HTTPException(status_code=status, detail=resposta)


@app.get("/api/companies/{company_id}")
async def get_company(company_id: str):
    """Lê dados de uma empresa específica - SEGUINDO PROTOCOLO RIGOROSAMENTE"""
    if not client_state.token:
        raise HTTPException(status_code=401, detail={"message": "Invalid token"})
    
    # Verifica se o usuário atual tem permissão
    if client_state.role != "company" or client_state.user_id != company_id:
        raise HTTPException(status_code=403, detail={"message": "Forbidden"})
    
    endpoint = f"/companies/{company_id}"
    status, resposta = await fazer_requisicao_servidor("GET", endpoint)
    
    
    if status == 200:
        dados_corretos = {
            "name": resposta.get("name", ""),
            "business": resposta.get("business", ""),
            "username": resposta.get("username", ""),
            "street": resposta.get("street", ""),
            "number": resposta.get("number", ""),
            "city": resposta.get("city", ""),
            "state": resposta.get("state", ""),
            "phone": resposta.get("phone", ""),
            "email": resposta.get("email", "")
        }
        
        if validar_dados_empresa(dados_corretos):
            return dados_corretos
        else:
            logger.error(" Formato dos dados da empresa não segue o protocolo")
            raise HTTPException(status_code=500, detail={"message": "Invalid data format from server"})
    elif status == 401:
        raise HTTPException(status_code=401, detail={"message": resposta.get("message", "Invalid token")})
    elif status == 403:
        raise HTTPException(status_code=403, detail={"message": resposta.get("message", "Forbidden")})
    elif status == 404:
        raise HTTPException(status_code=404, detail={"message": resposta.get("message", "Company not found")})
    else:
        raise HTTPException(status_code=status, detail=resposta)


@app.patch("/api/companies/{company_id}")
async def update_company(company_id: str, empresa: CompanyUpdate):
    """Atualiza perfil da empresa - SEGUINDO PROTOCOLO RIGOROSAMENTE"""
    
   
    if not client_state.token:
        logger.error(" Token não presente")
        raise HTTPException(status_code=401, detail={"message": "Invalid token"})
    
    
    if client_state.role != "company" or client_state.user_id != company_id:
        logger.error(f" Acesso negado: {client_state.role} tentando editar empresa {company_id}")
        raise HTTPException(status_code=403, detail={"message": "Forbidden"})
    
    if not client_state.user_id:
        logger.error(" User ID não encontrado")
        raise HTTPException(status_code=403, detail={"message": "Forbidden"})
    
    #  PREPARAR DADOS PARA ATUALIZAÇÃO
    update_data = empresa.dict()
    
    #  REMOVER SENHA SE ESTIVER VAZIA (servidor mantém a atual)
    if update_data.get('password') == '':
        del update_data['password']
        logger.info(" Senha vazia - servidor manterá senha atual")
    
    # Log detalhado para debug
    logger.info(f" PROTOCOLO UPDATE EMPRESA:")
    logger.info(f" User ID: {client_state.user_id}, Role: {client_state.role}")
    logger.info(f" Dados para atualização: {update_data}")
    logger.info(f" Endpoint: /companies/{client_state.user_id}")
    
    
    endpoint = f"/companies/{company_id}"
    status, resposta = await fazer_requisicao_servidor("PATCH", endpoint, update_data)
    
    
    logger.info(f" Resposta do servidor: Status {status}, Body: {resposta}")
    
    if status == 200:
        
        return {"message": "Updated"}
        
    elif status == 401:
        # ERRO 401: Token inválido/ausente
        raise HTTPException(
            status_code=401, 
            detail={"message": resposta.get("message", "Invalid token")}
        )
        
    elif status == 403:
        # ERRO 403: Tentando editar outra empresa
        raise HTTPException(
            status_code=403, 
            detail={"message": resposta.get("message", "Forbidden")}
        )
        
    elif status == 404:
        # ERRO 404: Empresa não encontrada
        raise HTTPException(
            status_code=404, 
            detail={"message": resposta.get("message", "Company not found")}
        )
        
    elif status == 422:
        # ERRO 422: Validação - formato específico do protocolo
        error_detail = formatar_erro_validacao(resposta.get("details", []))
        raise HTTPException(status_code=422, detail=error_detail)
        
    else:
        # Outros erros
        logger.error(f" Status code inesperado: {status}")
        raise HTTPException(status_code=status, detail=resposta)


#  ROTA: Excluir empresa 
@app.delete("/api/companies/{company_id}")
async def delete_company(company_id: str):
    """Exclui conta da empresa - SEGUINDO PROTOCOLO RIGOROSAMENTE"""
    
    #  VERIFICAÇÃO DE AUTENTICAÇÃO
    if not client_state.token:
        logger.error(" Token não presente para exclusão")
        raise HTTPException(status_code=401, detail={"message": "Invalid token"})
    
    #  DECODIFICA JWT PARA VERIFICAÇÕES
    payload = decodificar_jwt(client_state.token)
    jwt_user_id = payload.get("sub", "")
    jwt_role = payload.get("role", "")
    
    #  VERIFICAÇÃO RIGOROSA DE PERMISSÕES
    if jwt_role != "company":
        logger.error(f" Role inválida para exclusão: {jwt_role}")
        raise HTTPException(status_code=403, detail={"message": "Forbidden"})
    
    if jwt_user_id != company_id:
        logger.error(f" Tentativa de excluir outra empresa: {jwt_user_id} != {company_id}")
        raise HTTPException(status_code=403, detail={"message": "Forbidden"})
    
    #  VERIFICA SE O USER_ID DO CLIENTE ESTÁ CORRETO
    if client_state.user_id != company_id:
        logger.error(f" Inconsistência no user_id: {client_state.user_id} != {company_id}")
        raise HTTPException(status_code=403, detail={"message": "Forbidden"})
    
    logger.info(f" EXCLUSÃO EMPRESA: User {jwt_user_id} deletando empresa {company_id}")
    
    #  FAZ REQUISIÇÃO PARA O SERVIDOR
    endpoint = f"/companies/{company_id}"
    status, resposta = await fazer_requisicao_servidor("DELETE", endpoint)
    
    
    logger.info(f" Resposta do servidor (DELETE): Status {status}, Body: {resposta}")
    
    if status == 200:
        
        logger.info(" Empresa excluída com sucesso - limpando estado do cliente")
        
        # Limpa estado do cliente
        client_state.token = ""
        client_state.user_id = ""
        client_state.username = ""
        client_state.role = ""
        
        return {"message": "Company deleted successfully"}
    
    elif status == 401:
        #  ERRO 401: Token inválido/ausente
        raise HTTPException(
            status_code=401, 
            detail={"message": resposta.get("message", "Invalid token")}
        )
        
    elif status == 403:
        #  ERRO 403: Tentando deletar outra empresa
        raise HTTPException(
            status_code=403, 
            detail={"message": resposta.get("message", "Forbidden")}
        )
        
    elif status == 404:
        #  ERRO 404: Empresa não encontrada
        raise HTTPException(
            status_code=404, 
            detail={"message": resposta.get("message", "Company not found")}
        )
        
    elif status == 409:
        #  ERRO 409: Empresa com vagas ativas
        raise HTTPException(
            status_code=409,
            detail={"message": resposta.get("message", "Cannot delete company with active jobs")}
        )
        
    else:
        # Outros erros - repassa conforme protocolo
        logger.error(f" Status code inesperado na exclusão: {status}")
        raise HTTPException(status_code=status, detail=resposta)



# Rotas adicionais para usuários (mantidas para compatibilidade)
@app.get("/api/companies/{company_id}")
async def obter_perfil():
    """Obtém perfil do usuário/empresa logado - SEGUINDO PROTOCOLO"""
    if not client_state.user_id:
        raise HTTPException(status_code=401, detail={"message": "Usuário não autenticado"})
    
    # Para empresas, usa o protocolo específico de leitura
    if client_state.role == "company":
        return await get_company(client_state.user_id)
    else:
        # Mantém o comportamento original para usuários
        endpoint = f"/users/{client_state.user_id}"
        status, resposta = await fazer_requisicao_servidor("GET", endpoint)
        
        if status == 200:
            return resposta
        else:
            raise HTTPException(status_code=status, detail=resposta)

@app.patch("/api/perfil")
async def atualizar_perfil(usuario: UserUpdate):
    """Atualiza perfil do usuário - Campos None não são atualizados"""
    if not client_state.user_id:
        raise HTTPException(status_code=401, detail={"message": "Usuário não autenticado"})
    
    # Define a rota baseada no role
    if client_state.role == "company":
        # Para empresas, usa CompanyUpdate (será tratado no frontend)
        raise HTTPException(status_code=400, detail={"message": "Use /api/companies/{id} para atualizar empresas"})
    else:
        endpoint = f"/users/{client_state.user_id}"
        update_data = usuario.dict(exclude_unset=True, exclude_none=True)
        update_data.pop('username', None)
        
        for field in ['email', 'phone', 'experience', 'education']:
            if field in update_data and update_data[field] is None:
                del update_data[field]
            elif field in update_data and update_data[field] == "":
                update_data[field] = ""
        
        if 'phone' in update_data and update_data['phone'] is None:
            del update_data['phone']
        
        if 'password' in update_data and update_data['password'] is None:
            del update_data['password']
    
    status, resposta = await fazer_requisicao_servidor("PATCH", endpoint, update_data)
    
    if status == 200:
        return {"message": "Perfil atualizado com sucesso"}
    else:
        if status == 422:
            raise HTTPException(status_code=422, detail=formatar_erro_validacao(resposta.get("details", [])))
        raise HTTPException(status_code=status, detail=resposta)

# Rota para atualização de empresa via perfil (compatibilidade com frontend)
@app.patch("/api/perfil-empresa")
async def atualizar_perfil_empresa(empresa: CompanyUpdate):
    """Atualiza perfil da empresa via interface web"""
    if not client_state.user_id:
        raise HTTPException(status_code=401, detail={"message": "Usuário não autenticado"})
    
    if client_state.role != "company":
        raise HTTPException(status_code=403, detail={"message": "Acesso negado para não-empresas"})
    
    # Usa a mesma lógica da rota específica
    return await update_company(client_state.user_id, empresa)

# Rota para exclusão de conta
#  ROTA: Exclusão de conta genérica - CORRIGIDA
@app.delete("/api/companies/{company_id}")
async def excluir_conta():
    """Exclui a conta do usuário/empresa logado - SEGUINDO PROTOCOLO"""
    if not client_state.user_id:
        raise HTTPException(status_code=401, detail={"message": "Invalid token"})
    
    if client_state.role == "company":
        endpoint = f"/companies/{client_state.user_id}"
    else:
        endpoint = f"/users/{client_state.user_id}"
    
    status, resposta = await fazer_requisicao_servidor("DELETE", endpoint)
    
    #  TRATAMENTO DE STATUS CODES CONFORME PROTOCOLO
    if status == 200:
        #  SUCESSO: Mensagem específica por role
        success_message = "Company deleted successfully" if client_state.role == "company" else "User deleted successfully"
        
        # Limpa estado do cliente
        client_state.token = ""
        client_state.user_id = ""
        client_state.username = ""
        client_state.role = ""
        
        return {"message": success_message}
        
    else:
        # Repassa o erro conforme protocolo
        raise HTTPException(status_code=status, detail=resposta)
    
@app.get("/api/status")
async def status_cliente():
    """Retorna status atual do cliente"""
    return {
        "conectado": bool(client_state.servidor_base),
        "servidor": client_state.servidor_base,
        "autenticado": bool(client_state.token),
        "usuario": client_state.username,
        "role": client_state.role,
        "user_id": client_state.user_id
    }

# Rota principal - Interface Web (mantida igual)
@app.get("/", response_class=HTMLResponse)
async def interface_web():
    """Serve a interface web do cliente"""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
    <title>CareerConnect - Cliente</title>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
        * { 
            margin: 0; 
            padding: 0; 
            box-sizing: border-box; 
        }
        
        :root {
            --primary: #2c3e50;
            --primary-light: #34495e;
            --primary-dark: #1a252f;
            --secondary: #7f8c8d;
            --accent: #3498db;
            --accent-company: #e74c3c;
            --text: #2c3e50;
            --text-light: #7f8c8d;
            --background: #ecf0f1;
            --surface: #ffffff;
            --border: #bdc3c7;
            --success: #27ae60;
            --warning: #f39c12;
            --error: #e74c3c;
            --shadow: 0 2px 12px rgba(0,0,0,0.08);
            --shadow-lg: 0 8px 32px rgba(0,0,0,0.12);
        }
        
        body { 
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; 
            background: var(--background);
            color: var(--text);
            line-height: 1.6;
            font-weight: 400;
        }
        
        h1, h2, h3, h4, h5, h6 {
            font-weight: 600;
            line-height: 1.3;
            margin-bottom: 0.5em;
        }
        
        h1 { font-size: 2rem; }
        h2 { font-size: 1.5rem; }
        h3 { font-size: 1.25rem; }
        
        .icon {
            width: 18px;
            height: 18px;
            stroke: currentColor;
            stroke-width: 2;
            fill: none;
            stroke-linecap: round;
            stroke-linejoin: round;
        }
        
        .icon-small {
            width: 16px;
            height: 16px;
        }
        
        .app-container {
            display: none;
            min-height: 100vh;
            background: var(--background);
        }
        
        .auth-container {
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 2rem;
        }
        
        .auth-card {
            background: var(--surface);
            padding: 3rem;
            border-radius: 12px;
            box-shadow: var(--shadow-lg);
            width: 100%;
            max-width: 400px;
        }
        
        .logo {
            text-align: center;
            margin-bottom: 2rem;
        }
        
        .logo h1 {
            color: var(--primary);
            font-size: 1.75rem;
            font-weight: 700;
            letter-spacing: -0.5px;
        }
        
        .logo .subtitle {
            color: var(--text-light);
            font-size: 0.9rem;
            margin-top: 0.25rem;
        }
        
        .form-group {
            margin-bottom: 1.5rem;
        }
        
        label {
            display: block;
            margin-bottom: 0.5rem;
            color: var(--text);
            font-weight: 500;
            font-size: 0.9rem;
        }
        
        input, textarea, select {
            width: 100%;
            padding: 0.75rem 1rem;
            border: 1px solid var(--border);
            border-radius: 8px;
            font-size: 0.95rem;
            transition: all 0.2s ease;
            background: var(--surface);
            color: var(--text);
        }
        
        input:focus, textarea:focus, select:focus {
            outline: none;
            border-color: var(--accent);
            box-shadow: 0 0 0 3px rgba(52, 152, 219, 0.1);
        }
        
        textarea {
            resize: vertical;
            min-height: 80px;
            font-family: inherit;
        }
        
        .btn {
            padding: 0.75rem 1.5rem;
            border: none;
            border-radius: 8px;
            font-size: 0.95rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }
        
        .btn-primary {
            background: var(--primary);
            color: white;
        }
        
        .btn-primary:hover {
            background: var(--primary-light);
            transform: translateY(-1px);
        }
        
        .btn-company {
            background: var(--accent-company);
            color: white;
        }
        
        .btn-company:hover {
            background: #c0392b;
            transform: translateY(-1px);
        }
        
        .btn-secondary {
            background: var(--secondary);
            color: white;
        }
        
        .btn-outline {
            background: transparent;
            border: 1px solid var(--border);
            color: var(--text);
        }
        
        .btn-outline:hover {
            background: var(--background);
        }
        
        .btn-danger {
            background: var(--error);
            color: white;
        }
        
        .btn-danger:hover {
            background: #c0392b;
        }
        
        .btn-full {
            width: 100%;
        }
        
        .btn-small {
            padding: 0.5rem 1rem;
            font-size: 0.85rem;
        }
        
        .role-selector {
            display: flex;
            gap: 0.5rem;
            margin-bottom: 1.5rem;
        }
        
        .role-option {
            flex: 1;
            text-align: center;
            padding: 1rem;
            border: 2px solid var(--border);
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        
        .role-option:hover {
            border-color: var(--accent);
        }
        
        .role-option.selected {
            border-color: var(--accent);
            background: rgba(52, 152, 219, 0.1);
        }
        
        .role-option.company.selected {
            border-color: var(--accent-company);
            background: rgba(231, 76, 60, 0.1);
        }
        
        .role-icon {
            font-size: 1.5rem;
            margin-bottom: 0.5rem;
        }
        
        .sidebar {
            width: 260px;
            background: var(--surface);
            border-right: 1px solid var(--border);
            height: 100vh;
            position: fixed;
            left: 0;
            top: 0;
            padding: 2rem 0;
        }
        
        .sidebar-header {
            padding: 0 1.5rem 2rem;
            border-bottom: 1px solid var(--border);
            margin-bottom: 1rem;
        }
        
        .sidebar-menu {
            list-style: none;
        }
        
        .menu-item {
            padding: 0.75rem 1.5rem;
            cursor: pointer;
            transition: all 0.2s ease;
            display: flex;
            align-items: center;
            gap: 0.75rem;
            color: var(--text-light);
            text-decoration: none;
        }
        
        .menu-item:hover {
            background: var(--background);
            color: var(--text);
        }
        
        .menu-item.active {
            background: var(--accent);
            color: white;
        }
        
        .menu-item.active .icon {
            stroke: white;
        }
        
        .btn .icon {
            margin-right: 6px;
        }
        
        .main-content {
            margin-left: 260px;
            padding: 2rem;
            min-height: 100vh;
        }
        
        .content-section {
            display: none;
            background: var(--surface);
            padding: 2rem;
            border-radius: 12px;
            box-shadow: var(--shadow);
        }
        
        .content-section.active {
            display: block;
            animation: fadeIn 0.3s ease;
        }
        
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(10px); }
            to { opacity: 1; transform: translateY(0); }
        }
        
        .card {
            background: var(--surface);
            padding: 2rem;
            border-radius: 12px;
            box-shadow: var(--shadow);
            margin-bottom: 1.5rem;
        }
        
        .profile-field {
            margin: 1.5rem 0;
            padding: 1.5rem;
            background: var(--background);
            border-radius: 8px;
            border-left: 4px solid var(--accent);
        }
        
        .profile-field.company {
            border-left-color: var(--accent-company);
        }
        
        .field-label {
            font-weight: 600;
            color: var(--text);
            margin-bottom: 0.5rem;
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .field-value {
            color: var(--text-light);
            margin-bottom: 1rem;
        }
        
        .edit-field {
            display: none;
            margin-top: 1rem;
        }
        
        .field-actions {
            margin-top: 1rem;
            display: flex;
            gap: 0.5rem;
        }
        
        .edit-mode .field-value {
            display: none;
        }
        
        .edit-mode .edit-field {
            display: block;
        }
        
        .danger-zone {
            margin-top: 3rem;
            padding: 2rem;
            background: #fee;
            border: 1px solid #f5c6cb;
            border-radius: 8px;
        }
        
        .danger-zone h3 {
            color: var(--error);
            margin-bottom: 1rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        
        .status {
            padding: 1rem;
            border-radius: 8px;
            margin: 1rem 0;
            font-weight: 500;
            display: flex;
            align-items: center;
            gap: 0.5rem;
        }
        
        .status.success {
            background: #d4edda;
            color: var(--success);
            border: 1px solid #c3e6cb;
        }
        
        .status.error {
            background: #f8d7da;
            color: var(--error);
            border: 1px solid #f5c6cb;
        }
        
        .status.info {
            background: #d1ecf1;
            color: #0c5460;
            border: 1px solid #bee5eb;
        }
        
        .status.warning {
            background: #fff3cd;
            color: var(--warning);
            border: 1px solid #ffeaa7;
        }
        
        .modal {
            display: none;
            position: fixed;
            z-index: 1000;
            left: 0;
            top: 0;
            width: 100%;
            height: 100%;
            background-color: rgba(0,0,0,0.5);
            backdrop-filter: blur(4px);
        }
        
        .modal-content {
            background-color: var(--surface);
            margin: 15% auto;
            padding: 2rem;
            border-radius: 12px;
            width: 90%;
            max-width: 400px;
            box-shadow: var(--shadow-lg);
        }
        
        .modal-buttons {
            margin-top: 1.5rem;
            display: flex;
            gap: 0.75rem;
            justify-content: flex-end;
        }
        
        .text-center { text-align: center; }
        .text-muted { color: var(--text-light); }
        .mt-1 { margin-top: 0.5rem; }
        .mt-2 { margin-top: 1rem; }
        .mt-3 { margin-top: 1.5rem; }
        .mb-1 { margin-bottom: 0.5rem; }
        .mb-2 { margin-bottom: 1rem; }
        .mb-3 { margin-bottom: 1.5rem; }
        
        @media (max-width: 768px) {
            .sidebar {
                width: 100%;
                height: auto;
                position: relative;
            }
            
            .main-content {
                margin-left: 0;
            }
            
            .auth-card {
                padding: 2rem;
            }
            
            .modal-content {
                margin: 10% auto;
                width: 95%;
            }
        }
    </style>
    </head>
    <body>
        <!-- Tela de Autenticação -->
        <div id="authScreens">
            <!-- Conexão -->
            <div id="connectionDiv" class="auth-container">
                <div class="auth-card">
                    <div class="logo">
                        <h1>CareerConnect - Cliente</h1>
                        <div class="subtitle">Conecte-se a um servidor</div>
                    </div>
                    <div class="form-group">
                        <label for="ip">Endereço do Servidor</label>
                        <input type="text" id="ip" value="127.0.0.1" placeholder="IP do servidor">
                    </div>
                    <div class="form-group">
                        <label for="porta">Porta</label>
                        <input type="text" id="porta" value="8000" placeholder="Porta do servidor">
                    </div>
                    <button class="btn btn-primary btn-full" onclick="conectar()">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M5 12l5 5l10 -10"/>
                        </svg>
                        Conectar
                    </button>
                    <div id="status" class="status mt-2"></div>
                </div>
            </div>

            <!-- Seleção de Tipo de Login -->
            <div id="loginTypeDiv" class="auth-container" style="display:none;">
                <div class="auth-card">
                    <div class="logo">
                        <h1>CareerConnect</h1>
                        <div class="subtitle">Como você deseja entrar?</div>
                    </div>
                    
                    <div class="role-selector">
                        <div class="role-option selected" onclick="selectRole('user')" id="roleUser">
                            <div class="role-icon"></div>
                            <div>Usuário</div>
                            <small class="text-muted">Candidato a vagas</small>
                        </div>
                        <div class="role-option" onclick="selectRole('company')" id="roleCompany">
                            <div class="role-icon"></div>
                            <div>Empresa</div>
                            <small class="text-muted">Recrutador</small>
                        </div>
                    </div>
                    
                    <button class="btn btn-primary btn-full" onclick="proximoParaLogin()">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/>
                            <polyline points="10 17 15 12 10 7"/>
                            <line x1="15" y1="12" x2="3" y2="12"/>
                        </svg>
                        Continuar
                    </button>
                    
                    <div class="text-center mt-2">
                        <a class="text-muted" onclick="showScreen('registerTypeDiv')" style="cursor: pointer;">
                            Não possui uma conta? Cadastre-se
                        </a>
                    </div>
                </div>
            </div>

            <!-- Seleção de Tipo de Cadastro -->
            <div id="registerTypeDiv" class="auth-container" style="display:none;">
                <div class="auth-card">
                    <div class="logo">
                        <h1>CareerConnect</h1>
                        <div class="subtitle">Como você deseja se cadastrar?</div>
                    </div>
                    
                    <div class="role-selector">
                        <div class="role-option selected" onclick="selectRegisterRole('user')" id="registerRoleUser">
                            <div class="role-icon"></div>
                            <div>Usuário</div>
                            <small class="text-muted">Candidato a vagas</small>
                        </div>
                        <div class="role-option" onclick="selectRegisterRole('company')" id="registerRoleCompany">
                            <div class="role-icon"></div>
                            <div>Empresa</div>
                            <small class="text-muted">Recrutador</small>
                        </div>
                    </div>
                    
                    <button class="btn btn-primary btn-full" onclick="proximoParaCadastro()">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M12 3a9 9 0 0 1 9 9 9 9 0 0 1-9 9 9 9 0 0 1-9-9 9 9 0 0 1 9-9z"/>
                            <path d="M9 12l2 2l4-4"/>
                        </svg>
                        Continuar
                    </button>
                    
                    <div class="text-center mt-2">
                        <a class="text-muted" onclick="showScreen('loginTypeDiv')" style="cursor: pointer;">
                            Já possui uma conta? Faça login
                        </a>
                    </div>
                </div>
            </div>

            <!-- Login -->
            <div id="loginDiv" class="auth-container" style="display:none;">
                <div class="auth-card">
                    <div class="logo">
                        <h1 id="loginTitle">CareerConnect</h1>
                        <div class="subtitle" id="loginSubtitle">Faça login em sua conta</div>
                    </div>
                    <div class="form-group">
                        <label for="username_login">Usuário</label>
                        <input type="text" id="username_login" placeholder="Seu usuário">
                    </div>
                    <div class="form-group">
                        <label for="password_login">Senha</label>
                        <input type="password" id="password_login" placeholder="Sua senha">
                    </div>
                    <button class="btn btn-primary btn-full" id="loginButton" onclick="fazerLogin()">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/>
                            <polyline points="10 17 15 12 10 7"/>
                            <line x1="15" y1="12" x2="3" y2="12"/>
                        </svg>
                        Entrar
                    </button>
                    <div id="loginStatus" class="status mt-2"></div>
                    <div class="text-center mt-2">
                        <a class="text-muted" onclick="showScreen('registerTypeDiv')" style="cursor: pointer;">
                            Não possui uma conta? Cadastre-se
                        </a>
                    </div>
                </div>
            </div>

            <!-- Cadastro de Usuário -->
            <div id="registerUserDiv" class="auth-container" style="display:none;">
                <div class="auth-card">
                    <div class="logo">
                        <h1>CareerConnect</h1>
                        <div class="subtitle">Crie sua conta de usuário</div>
                    </div>
                    <div class="form-group">
                        <label for="name_reg">Nome Completo</label>
                        <input type="text" id="name_reg" placeholder="Seu nome completo" required>
                    </div>
                    <div class="form-group">
                        <label for="username_reg">Usuário</label>
                        <input type="text" id="username_reg" placeholder="Escolha um usuário" required>
                    </div>
                    <div class="form-group">
                        <label for="password_reg">Senha</label>
                        <input type="password" id="password_reg" placeholder="Crie uma senha" required>
                    </div>
                    <div class="form-group">
                        <label for="email_reg">Email</label>
                        <input type="email" id="email_reg" placeholder="seu@email.com">
                    </div>
                    <div class="form-group">
                        <label for="phone_reg">Telefone</label>
                        <input type="text" id="phone_reg" placeholder="41999998888">
                    </div>
                    <div class="form-group">
                        <label for="experience_reg">Experiência Profissional</label>
                        <textarea id="experience_reg" placeholder="Descreva sua experiência... (mínimo 10 caracteres)"></textarea>
                    </div>
                    <div class="form-group">
                        <label for="education_reg">Formação Acadêmica</label>
                        <textarea id="education_reg" placeholder="Descreva sua formação... (mínimo 10 caracteres)"></textarea>
                    </div>
                    <button class="btn btn-primary btn-full" onclick="fazerCadastroUsuario()">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M12 3a9 9 0 0 1 9 9 9 9 0 0 1-9 9 9 9 0 0 1-9-9 9 9 0 0 1 9-9z"/>
                            <path d="M9 12l2 2l4-4"/>
                        </svg>
                        Criar Conta de Usuário
                    </button>
                    <div id="registerUserStatus" class="status mt-2"></div>
                    <div class="text-center mt-2">
                        <a class="text-muted" onclick="showScreen('loginTypeDiv')" style="cursor: pointer;">
                            Já possui uma conta? Faça login
                        </a>
                    </div>
                </div>
            </div>

            <!-- Cadastro de Empresa -->
            <div id="registerCompanyDiv" class="auth-container" style="display:none;">
                <div class="auth-card">
                    <div class="logo">
                        <h1>CareerConnect</h1>
                        <div class="subtitle">Cadastre sua empresa</div>
                    </div>
                    <div class="form-group">
                        <label for="company_name">Nome da Empresa *</label>
                        <input type="text" id="company_name" placeholder="Nome da sua empresa" required>
                    </div>
                    <div class="form-group">
                        <label for="company_business">Ramo de Atividade *</label>
                        <input type="text" id="company_business" placeholder="Ex: Tecnologia, Alimentação, etc." required>
                    </div>
                    <div class="form-group">
                        <label for="company_username">Usuário *</label>
                        <input type="text" id="company_username" placeholder="Escolha um usuário" required>
                    </div>
                    <div class="form-group">
                        <label for="company_password">Senha *</label>
                        <input type="password" id="company_password" placeholder="Crie uma senha" required>
                    </div>
                    <div class="form-group">
                        <label for="company_street">Rua *</label>
                        <input type="text" id="company_street" placeholder="Nome da rua" required>
                    </div>
                    <div class="form-group">
                        <label for="company_number">Número *</label>
                        <input type="text" id="company_number" placeholder="Número do endereço" required>
                    </div>
                    <div class="form-group">
                        <label for="company_city">Cidade *</label>
                        <input type="text" id="company_city" placeholder="Cidade" required>
                    </div>
                    <div class="form-group">
                        <label for="company_state">Estado *</label>
                        <select id="company_state" required>
                            <option value="">Selecione um estado</option>
                            <option value="AC">Acre</option>
                            <option value="AL">Alagoas</option>
                            <option value="AP">Amapá</option>
                            <option value="AM">Amazonas</option>
                            <option value="BA">Bahia</option>
                            <option value="CE">Ceará</option>
                            <option value="DF">Distrito Federal</option>
                            <option value="ES">Espírito Santo</option>
                            <option value="GO">Goiás</option>
                            <option value="MA">Maranhão</option>
                            <option value="MT">Mato Grosso</option>
                            <option value="MS">Mato Grosso do Sul</option>
                            <option value="MG">Minas Gerais</option>
                            <option value="PA">Pará</option>
                            <option value="PB">Paraíba</option>
                            <option value="PR">Paraná</option>
                            <option value="PE">Pernambuco</option>
                            <option value="PI">Piauí</option>
                            <option value="RJ">Rio de Janeiro</option>
                            <option value="RN">Rio Grande do Norte</option>
                            <option value="RS">Rio Grande do Sul</option>
                            <option value="RO">Rondônia</option>
                            <option value="RR">Roraima</option>
                            <option value="SC">Santa Catarina</option>
                            <option value="SP">São Paulo</option>
                            <option value="SE">Sergipe</option>
                            <option value="TO">Tocantins</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label for="company_phone">Telefone *</label>
                        <input type="text" id="company_phone" placeholder="42995443534" required>
                    </div>
                    <div class="form-group">
                        <label for="company_email">Email *</label>
                        <input type="email" id="company_email" placeholder="empresa@email.com" required>
                    </div>
                    <button class="btn btn-company btn-full" onclick="fazerCadastroEmpresa()">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M12 3a9 9 0 0 1 9 9 9 9 0 0 1-9 9 9 9 0 0 1-9-9 9 9 0 0 1 9-9z"/>
                            <path d="M9 12l2 2l4-4"/>
                        </svg>
                        Cadastrar Empresa
                    </button>
                    <div id="registerCompanyStatus" class="status mt-2"></div>
                    <div class="text-center mt-2">
                        <a class="text-muted" onclick="showScreen('loginTypeDiv')" style="cursor: pointer;">
                            Já possui uma conta? Faça login
                        </a>
                    </div>
                </div>
            </div>
        </div>

        <!-- Aplicação Principal -->
        <div id="homePage" class="app-container" style="display:none;">
            <!-- Sidebar -->
            <div class="sidebar">
                <div class="sidebar-header">
                    <h2>CareerConnect</h2>
                    <div class="text-muted" id="welcomeUser">Bem-vindo</div>
                    <div class="text-muted" id="userRole" style="font-size: 0.8rem; margin-top: 0.25rem;"></div>
                    <div class="text-muted" id="serverInfo" style="font-size: 0.8rem; margin-top: 0.5rem;"></div>
                </div>
                <ul class="sidebar-menu">
                    <li class="menu-item active" onclick="showSection('homeSection')">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M3 9l9-7l9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>
                            <polyline points="9 22 9 12 15 12 15 22"/>
                        </svg>
                        Início
                    </li>
                    <li class="menu-item" onclick="showSection('profileSection')">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/>
                            <circle cx="12" cy="7" r="4"/>
                        </svg>
                        Meu Perfil
                    </li>
                    <li class="menu-item" onclick="showSection('serversSection')">
                        <svg class="icon" viewBox="0 0 24 24">
                            <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/>
                            <rect x="2" y="14" width="20" height="8" rx="2" ry="2"/>
                            <line x1="6" y1="6" x2="6.01" y2="6"/>
                            <line x1="6" y1="18" x2="6.01" y2="18"/>
                        </svg>
                        Servidores
                    </li>
                    <li class="menu-item" onclick="logout()" style="margin-top: 2rem; border-top: 1px solid var(--border); padding-top: 1rem;">
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/>
                            <polyline points="16 17 21 12 16 7"/>
                            <line x1="21" y1="12" x2="9" y2="12"/>
                        </svg>
                        Sair
                    </li>
                </ul>
            </div>

            <!-- Conteúdo Principal -->
            <div class="main-content">
                <!-- Seção Início -->
                <div id="homeSection" class="content-section active">
                    <div class="card">
                        <h1 id="homeTitle">Bem-vindo ao CareerConnect</h1>
                        <p class="text-muted" id="homeSubtitle">Cliente distribuído - Conecte-se a qualquer servidor da sala</p>
                        
                        <div class="mt-3">
                            <h3>Status da Conexão</h3>
                            <div class="profile-field">
                                <div class="field-label">Servidor Conectado</div>
                                <div class="field-value" id="currentServer">-</div>
                                
                                <div class="field-label">Usuário Autenticado</div>
                                <div class="field-value" id="currentUser">-</div>
                                
                                <div class="field-label">Tipo de Conta</div>
                                <div class="field-value" id="currentRole">-</div>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Seção Perfil -->
                <div id="profileSection" class="content-section">
                    <div class="card">
                        <h1 id="profileTitle">Meu Perfil</h1>
                        <div style="display: flex; justify-content: between; align-items: center; margin-bottom: 2rem;">
                            <button class="btn btn-outline" onclick="toggleEditMode()" id="editToggleBtn">
                                <svg class="icon icon-small" viewBox="0 0 24 24">
                                    <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
                                    <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
                                </svg>
                                Editar Perfil
                            </button>
                        </div>
                        
                        <div id="profileLoading" class="status info">
                            <svg class="icon icon-small" viewBox="0 0 24 24">
                                <path d="M12 2v4"/>
                                <path d="m16.2 7.8l2.9-2.9"/>
                                <path d="M18 12h4"/>
                                <path d="m16.2 16.2l2.9 2.9"/>
                                <path d="M12 18v4"/>
                                <path d="m4.9 19.1l2.9-2.9"/>
                                <path d="M2 12h4"/>
                                <path d="m4.9 4.9l2.9 2.9"/>
                            </svg>
                            Carregando dados do perfil...
                        </div>
                        
                        <!-- Conteúdo do Perfil do Usuário -->
                        <div id="userProfileContent" style="display:none;">
                            <!-- Campo Nome -->
                            <div class="profile-field" id="nameField">
                                <div class="field-label">Nome Completo</div>
                                <div class="field-value" id="profileName">-</div>
                                <div class="edit-field">
                                    <input type="text" id="editName" placeholder="Deixe em branco para manter atual">
                                    <small class="text-muted">Mínimo 4 caracteres se preenchido</small>
                                </div>
                            </div>

                            <!-- Campo Username -->
                            <div class="profile-field">
                                <div class="field-label">Usuário</div>
                                <div class="field-value" id="profileUsername">-</div>
                                <small class="text-muted">Usuário não pode ser alterado</small>
                            </div>

                            <!-- Campo Email -->
                            <div class="profile-field" id="emailField">
                                <div class="field-label">Email</div>
                                <div class="field-value" id="profileEmail">-</div>
                                <div class="edit-field">
                                    <input type="email" id="editEmail" placeholder="Deixe em branco para remover">
                                    <small class="text-muted">Deixe vazio para remover o email</small>
                                </div>
                            </div>

                            <!-- Campo Telefone -->
                            <div class="profile-field" id="phoneField">
                                <div class="field-label">Telefone</div>
                                <div class="field-value" id="profilePhone">-</div>
                                <div class="edit-field">
                                    <input type="text" id="editPhone" placeholder="Deixe em branco para remover">
                                    <small class="text-muted">Formato: 41999998888 (10-14 dígitos)</small>
                                </div>
                            </div>

                            <!-- Campo Experiência -->
                            <div class="profile-field" id="experienceField">
                                <div class="field-label">Experiência Profissional</div>
                                <div class="field-value" id="profileExperience">-</div>
                                <div class="edit-field">
                                    <textarea id="editExperience" placeholder="Deixe em branco para remover"></textarea>
                                    <small class="text-muted">Deixe vazio para remover a experiência</small>
                                </div>
                            </div>

                            <!-- Campo Educação -->
                            <div class="profile-field" id="educationField">
                                <div class="field-label">Formação Acadêmica</div>
                                <div class="field-value" id="profileEducation">-</div>
                                <div class="edit-field">
                                    <textarea id="editEducation" placeholder="Deixe em branco para remover"></textarea>
                                    <small class="text-muted">Deixe vazio para remover a formação</small>
                                </div>
                            </div>

                            <!-- Campo Senha -->
                            <div class="profile-field" id="passwordField">
                                <div class="field-label">Senha</div>
                                <div class="field-value">••••••••</div>
                                <div class="edit-field">
                                    <input type="password" id="editPassword" placeholder="Nova senha (deixe em branco para manter atual)">
                                    <small class="text-muted">Mínimo 3 caracteres se preenchida</small>
                                </div>
                            </div>
                        </div>
                        
                        <!-- Conteúdo do Perfil da Empresa -->
                        <div id="companyProfileContent" style="display:none;">
                            <!-- AVISO: Campos obrigatórios para empresas -->
                            <div class="status warning">
                                <svg class="icon" viewBox="0 0 24 24">
                                    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                                    <line x1="12" y1="9" x2="12" y2="13"/>
                                    <line x1="12" y1="17" x2="12.01" y2="17"/>
                                </svg>
                                <strong>ATENÇÃO:</strong> Para empresas, todos os campos são obrigatórios na atualização
                            </div>

                            <!-- Campo Nome da Empresa -->
                            <div class="profile-field company" id="companyNameField">
                                <div class="field-label">Nome da Empresa *</div>
                                <div class="field-value" id="companyProfileName">-</div>
                                <div class="edit-field">
                                    <input type="text" id="editCompanyName" placeholder="Nome da empresa" required>
                                    <small class="text-muted">Mínimo 4 caracteres</small>
                                </div>
                            </div>

                            <!-- Campo Ramo -->
                            <div class="profile-field company" id="businessField">
                                <div class="field-label">Ramo de Atividade *</div>
                                <div class="field-value" id="companyProfileBusiness">-</div>
                                <div class="edit-field">
                                    <input type="text" id="editBusiness" placeholder="Ramo de atividade" required>
                                    <small class="text-muted">Mínimo 4 caracteres</small>
                                </div>
                            </div>

                            <!-- Campo Username -->
                            <div class="profile-field company">
                                <div class="field-label">Usuário</div>
                                <div class="field-value" id="companyProfileUsername">-</div>
                                <small class="text-muted">Usuário não pode ser alterado</small>
                            </div>

                            <!-- Campo Endereço -->
                            <div class="profile-field company" id="addressField">
                                <div class="field-label">Endereço *</div>
                                <div class="field-value" id="companyProfileAddress">-</div>
                                <div class="edit-field">
                                    <div style="display: grid; grid-template-columns: 2fr 1fr; gap: 0.5rem; margin-bottom: 0.5rem;">
                                        <div>
                                            <label>Rua *</label>
                                            <input type="text" id="editStreet" placeholder="Rua" required>
                                        </div>
                                        <div>
                                            <label>Número *</label>
                                            <input type="text" id="editNumber" placeholder="Número" required>
                                        </div>
                                    </div>
                                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0.5rem;">
                                        <div>
                                            <label>Cidade *</label>
                                            <input type="text" id="editCity" placeholder="Cidade" required>
                                        </div>
                                        <div>
                                            <label>Estado *</label>
                                            <select id="editState" required>
                                                <option value="">Selecione</option>
                                                <option value="AC">Acre</option>
                                                <option value="AL">Alagoas</option>
                                                <option value="AP">Amapá</option>
                                                <option value="AM">Amazonas</option>
                                                <option value="BA">Bahia</option>
                                                <option value="CE">Ceará</option>
                                                <option value="DF">Distrito Federal</option>
                                                <option value="ES">Espírito Santo</option>
                                                <option value="GO">Goiás</option>
                                                <option value="MA">Maranhão</option>
                                                <option value="MT">Mato Grosso</option>
                                                <option value="MS">Mato Grosso do Sul</option>
                                                <option value="MG">Minas Gerais</option>
                                                <option value="PA">Pará</option>
                                                <option value="PB">Paraíba</option>
                                                <option value="PR">Paraná</option>
                                                <option value="PE">Pernambuco</option>
                                                <option value="PI">Piauí</option>
                                                <option value="RJ">Rio de Janeiro</option>
                                                <option value="RN">Rio Grande do Norte</option>
                                                <option value="RS">Rio Grande do Sul</option>
                                                <option value="RO">Rondônia</option>
                                                <option value="RR">Roraima</option>
                                                <option value="SC">Santa Catarina</option>
                                                <option value="SP">São Paulo</option>
                                                <option value="SE">Sergipe</option>
                                                <option value="TO">Tocantins</option>
                                            </select>
                                        </div>
                                    </div>
                                </div>
                            </div>

                            <!-- Campo Telefone -->
                            <div class="profile-field company" id="companyPhoneField">
                                <div class="field-label">Telefone *</div>
                                <div class="field-value" id="companyProfilePhone">-</div>
                                <div class="edit-field">
                                    <input type="text" id="editCompanyPhone" placeholder="42995443534" required>
                                    <small class="text-muted">Formato: 42995443534 (10-14 dígitos)</small>
                                </div>
                            </div>

                            <!-- Campo Email -->
                            <div class="profile-field company" id="companyEmailField">
                                <div class="field-label">Email *</div>
                                <div class="field-value" id="companyProfileEmail">-</div>
                                <div class="edit-field">
                                    <input type="email" id="editCompanyEmail" placeholder="empresa@email.com" required>
                                    <small class="text-muted">Email válido obrigatório</small>
                                </div>
                            </div>

                            <!-- Campo Senha -->
                            <div class="profile-field company" id="companyPasswordField">
                                <div class="field-label">Senha *</div>
                                <div class="field-value">••••••••</div>
                                <div class="edit-field">
                                    <input type="password" id="editCompanyPassword" placeholder="Nova senha" required>
                                    <small class="text-muted">Mínimo 3 caracteres</small>
                                </div>
                            </div>
                        </div>

                        <!-- Botão Salvar Alterações -->
                        <div class="profile-field" style="background: #e8f5e8; border-left-color: var(--success);">
                            <div class="field-label">Salvar Alterações</div>
                            <p class="text-muted" id="saveInstructions">
                                Clique no botão abaixo para salvar todas as alterações feitas acima
                            </p>
                            <div class="field-actions">
                                <button class="btn btn-primary" id="saveButton" onclick="salvarTodasAlteracoes()">
                                    <svg class="icon icon-small" viewBox="0 0 24 24">
                                        <path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/>
                                        <polyline points="17 21 17 13 7 13 7 21"/>
                                        <polyline points="7 3 7 8 15 8"/>
                                    </svg>
                                    Salvar Todas as Alterações
                                </button>
                                <button class="btn btn-outline" onclick="cancelarTodasAlteracoes()">
                                    <svg class="icon icon-small" viewBox="0 0 24 24">
                                        <line x1="18" y1="6" x2="6" y2="18"/>
                                        <line x1="6" y1="6" x2="18" y2="18"/>
                                    </svg>
                                    Cancelar
                                </button>
                            </div>
                        </div>

                        <!-- Zona de Perigo -->
                        <div class="danger-zone">
                            <h3>
                                <svg class="icon icon-small" viewBox="0 0 24 24">
                                    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                                    <line x1="12" y1="9" x2="12" y2="13"/>
                                    <line x1="12" y1="17" x2="12.01" y2="17"/>
                                </svg>
                                Zona de Perigo
                            </h3>
                            <p class="text-muted">Esta ação não pode ser desfeita. Todos os seus dados serão permanentemente excluídos.</p>
                            <button class="btn btn-danger mt-2" onclick="showDeleteModal()">
                                <svg class="icon icon-small" viewBox="0 0 24 24">
                                    <path d="M3 6h18"/>
                                    <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                                    <line x1="10" y1="11" x2="10" y2="17"/>
                                    <line x1="14" y1="11" x2="14" y2="17"/>
                                </svg>
                                Excluir Minha Conta
                            </button>
                        </div>
                        <div id="profileError" class="status error" style="display:none;"></div>
                        <div id="profileSuccess" class="status success" style="display:none;"></div>
                    </div>
                </div>

                <!-- Seção: Gerenciar Servidores -->
                <div id="serversSection" class="content-section">
                    <div class="card">
                        <h1>Gerenciar Servidores</h1>
                        <p class="text-muted">Conecte-se a diferentes servidores da sala</p>
                        
                        <div class="form-group mt-3">
                            <label>Servidores Conhecidos</label>
                            <div id="serverList" class="profile-field">
                                <!-- Lista de servidores será preenchida via JavaScript -->
                            </div>
                        </div>
                        
                        <div class="form-group">
                            <label>Adicionar Novo Servidor</label>
                            <div style="display: grid; grid-template-columns: 2fr 1fr auto; gap: 0.5rem; align-items: end;">
                                <div>
                                    <label for="newServerIp">IP</label>
                                    <input type="text" id="newServerIp" placeholder="192.168.1.100">
                                </div>
                                <div>
                                    <label for="newServerPort">Porta</label>
                                    <input type="text" id="newServerPort" placeholder="8000" value="8000">
                                </div>
                                <div>
                                    <button class="btn btn-primary" onclick="adicionarServidor()" style="white-space: nowrap;">
                                        <svg class="icon icon-small" viewBox="0 0 24 24">
                                            <path d="M12 5v14"/>
                                            <path d="M5 12h14"/>
                                        </svg>
                                        Adicionar
                                    </button>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Modal de Confirmação de Exclusão -->
        <div id="deleteModal" class="modal">
            <div class="modal-content">
                <h2>
                    <svg class="icon icon-small" viewBox="0 0 24 24">
                        <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                        <line x1="12" y1="9" x2="12" y2="13"/>
                        <line x1="12" y1="17" x2="12.01" y2="17"/>
                    </svg>
                    Confirmar Exclusão
                </h2>
                <p class="text-muted">Tem certeza que deseja excluir sua conta permanentemente?</p>
                <p><strong>Esta ação não pode ser desfeita!</strong></p>
                <div class="modal-buttons">
                    <button class="btn btn-danger" onclick="confirmDelete()">
                        <svg class="icon icon-small" viewBox="0 0 24 24">
                            <path d="M3 6h18"/>
                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                            <line x1="10" y1="11" x2="10" y2="17"/>
                            <line x1="14" y1="11" x2="14" y2="17"/>
                        </svg>
                        Excluir Conta
                    </button>
                    <button class="btn btn-outline" onclick="hideDeleteModal()">
                        <svg class="icon icon-small" viewBox="0 0 24 24">
                            <line x1="18" y1="6" x2="6" y2="18"/>
                            <line x1="6" y1="6" x2="18" y2="18"/>
                        </svg>
                        Cancelar
                    </button>
                </div>
            </div>
        </div>

        <script>
            // Estado do cliente
            let servidorBase = '';
            let currentToken = '';
            let currentUserId = '';
            let currentUsername = '';
            let currentRole = '';
            let isEditMode = false;
            let originalData = {};
            let servidoresConhecidos = JSON.parse(localStorage.getItem('servidoresConhecidos') || '[]');
            
            // Estado do tipo de login/cadastro
            let selectedRole = 'user';
            let selectedRegisterRole = 'user';

            // Função para decodificar JWT no frontend
            function decodificarJWT(token) {
                try {
                    const parts = token.split('.');
                    if (parts.length !== 3) return {};
                    const payload = parts[1];
                    const decoded = atob(payload);
                    return JSON.parse(decoded);
                } catch (e) {
                    console.error('Erro ao decodificar JWT:', e);
                    return {};
                }
            }

            // Funções de comunicação com a API do cliente
            async function apiRequest(endpoint, options = {}) {
                try {
                    const response = await fetch(endpoint, {
                        headers: {
                            'Content-Type': 'application/json',
                            ...options.headers
                        },
                        ...options
                    });
                    
                    let data;
                    try {
                        data = await response.json();
                    } catch {
                        data = await response.text();
                    }
                    
                    const success = response.status >= 200 && response.status < 300;
                    
                    return { 
                        success: success, 
                        status: response.status, 
                        data: data 
                    };
                    
                } catch (error) {
                    return { 
                        success: false, 
                        error: error.message,
                        status: 0 
                    };
                }
            }

            function setStatus(elementId, message, type = 'info') {
                const element = document.getElementById(elementId);
                element.className = `status ${type}`;
                element.innerHTML = message;
                element.style.display = 'block';
            }
            
            function hideStatus(elementId) {
                document.getElementById(elementId).style.display = 'none';
            }
            
            function showScreen(screenId) {
                document.getElementById('connectionDiv').style.display = 'none';
                document.getElementById('loginTypeDiv').style.display = 'none';
                document.getElementById('registerTypeDiv').style.display = 'none';
                document.getElementById('loginDiv').style.display = 'none';
                document.getElementById('registerUserDiv').style.display = 'none';
                document.getElementById('registerCompanyDiv').style.display = 'none';
                document.getElementById('homePage').style.display = 'none';
                
                document.getElementById(screenId).style.display = 'flex';
            }

            function selectRole(role) {
                selectedRole = role;
                document.getElementById('roleUser').classList.toggle('selected', role === 'user');
                document.getElementById('roleCompany').classList.toggle('selected', role === 'company');
            }

            function selectRegisterRole(role) {
                selectedRegisterRole = role;
                document.getElementById('registerRoleUser').classList.toggle('selected', role === 'user');
                document.getElementById('registerRoleCompany').classList.toggle('selected', role === 'company');
            }

            function proximoParaLogin() {
                // Atualiza o título do login baseado no role selecionado
                const title = document.getElementById('loginTitle');
                const subtitle = document.getElementById('loginSubtitle');
                const button = document.getElementById('loginButton');
                
                if (selectedRole === 'company') {
                    title.textContent = 'CareerConnect - Empresa';
                    subtitle.textContent = 'Faça login em sua conta de empresa';
                    button.innerHTML = `
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/>
                            <polyline points="10 17 15 12 10 7"/>
                            <line x1="15" y1="12" x2="3" y2="12"/>
                        </svg>
                        Entrar como Empresa
                    `;
                    button.className = 'btn btn-company btn-full';
                } else {
                    title.textContent = 'CareerConnect';
                    subtitle.textContent = 'Faça login em sua conta de usuário';
                    button.innerHTML = `
                        <svg class="icon" viewBox="0 0 24 24">
                            <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/>
                            <polyline points="10 17 15 12 10 7"/>
                            <line x1="15" y1="12" x2="3" y2="12"/>
                        </svg>
                        Entrar como Usuário
                    `;
                    button.className = 'btn btn-primary btn-full';
                }
                
                showScreen('loginDiv');
            }

            function proximoParaCadastro() {
                if (selectedRegisterRole === 'company') {
                    showScreen('registerCompanyDiv');
                } else {
                    showScreen('registerUserDiv');
                }
            }

            function showSection(sectionId) {
                document.querySelectorAll('.menu-item').forEach(item => {
                    item.classList.remove('active');
                });
                event.currentTarget.classList.add('active');
                
                document.querySelectorAll('.content-section').forEach(section => {
                    section.classList.remove('active');
                });
                document.getElementById(sectionId).classList.add('active');
                
                if (sectionId === 'profileSection') {
                    carregarPerfil();
                } else if (sectionId === 'serversSection') {
                    atualizarListaServidores();
                } else if (sectionId === 'homeSection') {
                    atualizarHomeSection();
                }
            }

            function atualizarHomeSection() {
                const title = document.getElementById('homeTitle');
                const subtitle = document.getElementById('homeSubtitle');
                
                if (currentRole === 'company') {
                    title.textContent = 'Bem-vindo, Empresa!';
                    subtitle.textContent = 'Gerencie seus dados corporativos';
                } else {
                    title.textContent = 'Bem-vindo ao CareerConnect';
                    subtitle.textContent = 'Cliente distribuído - Conecte-se a qualquer servidor da sala';
                }
                
                // Atualizar informações de status
                document.getElementById('currentServer').textContent = servidorBase || 'Não conectado';
                document.getElementById('currentUser').textContent = currentUsername || 'Não autenticado';
                document.getElementById('currentRole').textContent = currentRole === 'company' ? 'Empresa' : 'Usuário';
            }

            async function toggleEditMode() {
                if (!isEditMode) {
                    //  ANTES DE EDITAR: CARREGAR DADOS ATUAIS (APENAS PARA EMPRESAS)
                    if (currentRole === 'company') {
                        setStatus('profileSuccess', ' Carregando dados atuais...', 'info');
                        
                        const carregou = await carregarDadosEmpresaParaEdicao();
                        
                        if (!carregou) {
                            setStatus('profileError', ' Erro ao carregar dados da empresa', 'error');
                            return;
                        }
                        
                        hideStatus('profileError');
                        hideStatus('profileSuccess');
                    }
                }
                
                isEditMode = !isEditMode;
                const profileContent = currentRole === 'company' ? 
                    document.getElementById('companyProfileContent') : 
                    document.getElementById('userProfileContent');
                const editBtn = document.getElementById('editToggleBtn');
                const saveInstructions = document.getElementById('saveInstructions');
                
                if (isEditMode) {
                    profileContent.classList.add('edit-mode');
                    editBtn.innerHTML = `
                        <svg class="icon icon-small" viewBox="0 0 24 24">
                            <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                            <circle cx="12" cy="12" r="3"/>
                        </svg>
                        Visualizar Perfil
                    `;
                    editBtn.classList.remove('btn-outline');
                    editBtn.classList.add('btn-secondary');
                    
                    //  INSTRUÇÕES ESPECÍFICAS PARA EMPRESA
                    if (currentRole === 'company') {
                        saveInstructions.innerHTML = `
                            <strong> INSTRUÇÕES:</strong><br>
                            • Todos os campos são obrigatórios<br>
                            • Preencha apenas os campos que deseja alterar<br>
                            • <strong>Senha:</strong> Deixe em branco para manter a senha atual<br>
                            • Clique em "Salvar Todas as Alterações" para enviar
                        `;
                    } else {
                        saveInstructions.innerHTML = 'Clique no botão abaixo para salvar todas as alterações feitas acima';
                    }
                    
                    //  SALVAR DADOS ORIGINAIS PARA COMPARAÇÃO
                    if (currentRole === 'company') {
                        originalData = {
                            name: document.getElementById('editCompanyName').value,
                            business: document.getElementById('editBusiness').value,
                            street: document.getElementById('editStreet').value,
                            number: document.getElementById('editNumber').value,
                            city: document.getElementById('editCity').value,
                            state: document.getElementById('editState').value,
                            phone: document.getElementById('editCompanyPhone').value,
                            email: document.getElementById('editCompanyEmail').value,
                            password: document.getElementById('editCompanyPassword').value
                        };
                    } else {
                        originalData = {
                            name: document.getElementById('editName').value,
                            email: document.getElementById('editEmail').value,
                            phone: document.getElementById('editPhone').value,
                            experience: document.getElementById('editExperience').value,
                            education: document.getElementById('editEducation').value,
                            password: document.getElementById('editPassword').value
                        };
                    }
                    
                } else {
                    profileContent.classList.remove('edit-mode');
                    editBtn.innerHTML = `
                        <svg class="icon icon-small" viewBox="0 0 24 24">
                            <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
                            <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
                        </svg>
                        Editar Perfil
                    `;
                    editBtn.classList.remove('btn-secondary');
                    editBtn.classList.add('btn-outline');
                    saveInstructions.innerHTML = 'Clique no botão abaixo para salvar todas as alterações feitas acima';
                    
                    if (!confirm('Deseja descartar as alterações não salvas?')) {
                        profileContent.classList.add('edit-mode');
                        editBtn.innerHTML = `
                            <svg class="icon icon-small" viewBox="0 0 24 24">
                                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                                <circle cx="12" cy="12" r="3"/>
                            </svg>
                            Visualizar Perfil
                        `;
                        editBtn.classList.remove('btn-outline');
                        editBtn.classList.add('btn-secondary');
                        return;
                    }
                    
                    //  RESTAURAR VALORES ORIGINAIS
                    if (currentRole === 'company') {
                        document.getElementById('editCompanyName').value = originalData.name || '';
                        document.getElementById('editBusiness').value = originalData.business || '';
                        document.getElementById('editStreet').value = originalData.street || '';
                        document.getElementById('editNumber').value = originalData.number || '';
                        document.getElementById('editCity').value = originalData.city || '';
                        document.getElementById('editState').value = originalData.state || '';
                        document.getElementById('editCompanyPhone').value = originalData.phone || '';
                        document.getElementById('editCompanyEmail').value = originalData.email || '';
                        document.getElementById('editCompanyPassword').value = '';
                    } else {
                        document.getElementById('editName').value = originalData.name || '';
                        document.getElementById('editEmail').value = originalData.email || '';
                        document.getElementById('editPhone').value = originalData.phone || '';
                        document.getElementById('editExperience').value = originalData.experience || '';
                        document.getElementById('editEducation').value = originalData.education || '';
                        document.getElementById('editPassword').value = '';
                    }
                }
            }

            function cancelarTodasAlteracoes() {
                // Restaurar valores originais
                if (currentRole === 'company') {
                    document.getElementById('editCompanyName').value = originalData.name || '';
                    document.getElementById('editBusiness').value = originalData.business || '';
                    document.getElementById('editStreet').value = originalData.street || '';
                    document.getElementById('editNumber').value = originalData.number || '';
                    document.getElementById('editCity').value = originalData.city || '';
                    document.getElementById('editState').value = originalData.state || '';
                    document.getElementById('editCompanyPhone').value = originalData.phone || '';
                    document.getElementById('editCompanyEmail').value = originalData.email || '';
                    document.getElementById('editCompanyPassword').value = '';
                } else {
                    document.getElementById('editName').value = originalData.name || '';
                    document.getElementById('editEmail').value = originalData.email || '';
                    document.getElementById('editPhone').value = originalData.phone || '';
                    document.getElementById('editExperience').value = originalData.experience || '';
                    document.getElementById('editEducation').value = originalData.education || '';
                    document.getElementById('editPassword').value = '';
                }
                
                // Sair do modo de edição
                isEditMode = false;
                const profileContent = currentRole === 'company' ? 
                    document.getElementById('companyProfileContent') : 
                    document.getElementById('userProfileContent');
                profileContent.classList.remove('edit-mode');
                document.getElementById('editToggleBtn').innerHTML = `
                    <svg class="icon icon-small" viewBox="0 0 24 24">
                        <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
                        <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
                    </svg>
                    Editar Perfil
                `;
                document.getElementById('editToggleBtn').classList.remove('btn-secondary');
                document.getElementById('editToggleBtn').classList.add('btn-outline');
                
                setStatus('profileSuccess', 'Alterações canceladas.', 'info');
            }

            // Função auxiliar para sair do modo edição
            function sairModoEdicao() {
                isEditMode = false;
                const profileContent = currentRole === 'company' ? 
                    document.getElementById('companyProfileContent') : 
                    document.getElementById('userProfileContent');
                profileContent.classList.remove('edit-mode');
                document.getElementById('editToggleBtn').innerHTML = `
                    <svg class="icon icon-small" viewBox="0 0 24 24">
                        <path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/>
                        <path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>
                    </svg>
                    Editar Perfil
                `;
                document.getElementById('editToggleBtn').classList.remove('btn-secondary');
                document.getElementById('editToggleBtn').classList.add('btn-outline');
            }

            async function carregarDadosEmpresaParaEdicao() {
                try {
                    //  BUSCAR DADOS ATUAIS DA EMPRESA
                    const result = await apiRequest(`/api/companies/${currentUserId}`);
                    
                    if (result.success) {
                        console.log(' Dados da empresa carregados para edição:', result.data);
                        
                        //  PREENCHER FORMULÁRIO COM DADOS EXISTENTES
                        document.getElementById('editCompanyName').value = result.data.name || '';
                        document.getElementById('editBusiness').value = result.data.business || '';
                        document.getElementById('editStreet').value = result.data.street || '';
                        document.getElementById('editNumber').value = result.data.number || '';
                        document.getElementById('editCity').value = result.data.city || '';
                        document.getElementById('editState').value = result.data.state || '';
                        document.getElementById('editCompanyPhone').value = result.data.phone || '';
                        document.getElementById('editCompanyEmail').value = result.data.email || '';
                        document.getElementById('editCompanyPassword').value = ''; //  Senha sempre vazia inicialmente
                        
                        //  SALVAR DADOS ORIGINAIS PARA COMPARAÇÃO
                        originalData = {
                            name: result.data.name || '',
                            business: result.data.business || '',
                            street: result.data.street || '',
                            number: result.data.number || '',
                            city: result.data.city || '',
                            state: result.data.state || '',
                            phone: result.data.phone || '',
                            email: result.data.email || '',
                            password: ''
                        };
                        
                        return true;
                    } else {
                        console.error(' Erro ao carregar dados da empresa:', result);
                        return false;
                    }
                } catch (error) {
                    console.error(' Erro de comunicação:', error);
                    return false;
                }
            }

            async function salvarTodasAlteracoes() {
                hideStatus('profileError');
                hideStatus('profileSuccess');
                
                setStatus('profileSuccess', ' Salvando alterações...', 'info');

                let updateData = {};
                let endpoint = '';

                if (currentRole === 'company') {
                    endpoint = '/api/perfil-empresa';
                    
                    //  CAMPOS OBRIGATÓRIOS CONFORME PROTOCOLO
                    updateData = {
                        name: document.getElementById('editCompanyName').value.trim(),
                        business: document.getElementById('editBusiness').value.trim(),
                        street: document.getElementById('editStreet').value.trim(),
                        number: document.getElementById('editNumber').value.trim(),
                        city: document.getElementById('editCity').value.trim(),
                        state: document.getElementById('editState').value,
                        phone: document.getElementById('editCompanyPhone').value.trim(),
                        email: document.getElementById('editCompanyEmail').value.trim(),
                        password: document.getElementById('editCompanyPassword').value.trim()
                    };

                    //  VALIDAÇÃO: Todos os campos obrigatórios (exceto senha que pode ser vazia)
                    const camposObrigatorios = ['name', 'business', 'street', 'number', 'city', 'state', 'phone', 'email'];
                    for (const campo of camposObrigatorios) {
                        if (!updateData[campo]) {
                            setStatus('profileError', ` Campo ${campo} é obrigatório para empresas`, 'error');
                            return;
                        }
                    }

                    //  SE SENHA ESTIVER VAZIA, REMOVER DO UPDATE (servidor mantém atual)
                    if (updateData.password === '') {
                        delete updateData.password;
                        console.log(' Senha vazia - servidor manterá senha atual');
                    }

                } else {
                    endpoint = '/api/perfil';
                    
                    
                    const name = document.getElementById('editName').value.trim();
                    const email = document.getElementById('editEmail').value.trim();
                    const phone = document.getElementById('editPhone').value.trim();
                    const experience = document.getElementById('editExperience').value.trim();
                    const education = document.getElementById('editEducation').value.trim();
                    const password = document.getElementById('editPassword').value.trim();

                    
                    if (name !== '' && name !== originalData.name) {
                        updateData.name = name;
                    }
                    if (email !== originalData.email) {
                        updateData.email = email || "";
                    }
                    if (phone !== originalData.phone) {
                        updateData.phone = phone || "";
                    }
                    if (experience !== originalData.experience) {
                        updateData.experience = experience || "";
                    }
                    if (education !== originalData.education) {
                        updateData.education = education || "";
                    }
                    if (password !== '') {
                        updateData.password = password;
                    }
                }

                console.log(' Dados para atualização (protocolo):', updateData);

                
                if (Object.keys(updateData).length === 0 && currentRole !== 'company') {
                    setStatus('profileSuccess', 'ℹ Nenhuma alteração para salvar.', 'info');
                    return;
                }

                const result = await apiRequest(endpoint, {
                    method: 'PATCH',
                    body: JSON.stringify(updateData)
                });

                console.log(' Resposta do servidor (protocolo):', result);

                if (result.success) {
                    
                    if (result.data.message === "Updated") {
                        setStatus('profileSuccess', ' Empresa atualizada com sucesso!', 'success');
                    } else {
                        setStatus('profileSuccess', ' ' + result.data.message, 'success');
                    }
                    
                    
                    if (currentRole === 'company') {
                        originalData = {
                            name: updateData.name,
                            business: updateData.business,
                            street: updateData.street,
                            number: updateData.number,
                            city: updateData.city,
                            state: updateData.state,
                            phone: updateData.phone,
                            email: updateData.email,
                            password: ''
                        };
                        document.getElementById('editCompanyPassword').value = '';
                    } else {
                        originalData = {
                            name: updateData.name || originalData.name,
                            email: updateData.email !== undefined ? updateData.email : originalData.email,
                            phone: updateData.phone !== undefined ? updateData.phone : originalData.phone,
                            experience: updateData.experience !== undefined ? updateData.experience : originalData.experience,
                            education: updateData.education !== undefined ? updateData.education : originalData.education,
                            password: ''
                        };
                        document.getElementById('editPassword').value = '';
                    }
                    
                    
                    setTimeout(() => {
                        carregarPerfil();
                        sairModoEdicao();
                    }, 1500);
                    
                } else {
                    
                    let errorMsg = ' ';
                    
                    if (result.status === 401) {
                        errorMsg += 'Token inválido. Faça login novamente.';
                    } else if (result.status === 403) {
                        errorMsg += 'Acesso negado. Você não tem permissão para editar esta empresa.';
                    } else if (result.status === 404) {
                        errorMsg += 'Empresa não encontrada.';
                    } else if (result.status === 422) {
                        
                        if (result.data.details && result.data.details.length > 0) {
                            const errors = result.data.details.map(d => {
                                const fieldNames = {
                                    'name': 'Nome',
                                    'business': 'Ramo',
                                    'street': 'Rua', 
                                    'number': 'Número',
                                    'city': 'Cidade',
                                    'state': 'Estado',
                                    'phone': 'Telefone',
                                    'email': 'Email',
                                    'password': 'Senha'
                                };
                                const fieldName = fieldNames[d.field] || d.field;
                                const errorMessages = {
                                    'invalid_format': 'formato inválido',
                                    'must_be_positive_int': 'deve ser número positivo',
                                    'invalid_state': 'estado inválido',
                                    'invalid_length': 'tamanho inválido',
                                    'invalid_format_username': 'formato de usuário inválido',
                                    'invalid_format_password': 'formato de senha inválido'
                                };
                                const errorMsg = errorMessages[d.error] || d.error;
                                return `${fieldName}: ${errorMsg}`;
                            }).join(', ');
                            errorMsg += `Erro de validação: ${errors}`;
                        } else {
                            errorMsg += result.data.message || 'Erro de validação nos dados';
                        }
                    } else {
                        errorMsg += result.data.detail || result.data.message || `Erro ${result.status}`;
                    }
                    
                    setStatus('profileError', errorMsg, 'error');
                }
            }

            function showDeleteModal() {
                document.getElementById('deleteModal').style.display = 'block';
            }

            function hideDeleteModal() {
                document.getElementById('deleteModal').style.display = 'none';
            }

            async function confirmDelete() {
    hideDeleteModal();
    setStatus('profileSuccess', ' Excluindo conta...', 'info');

    try {
        const result = await apiRequest('/api/conta', {
            method: 'DELETE'
        });

        if (result.success) {
            
            const successMessage = currentRole === 'company' ? 
                ' Empresa excluída com sucesso!' : 
                ' Usuário excluído com sucesso!';
            
            setStatus('profileSuccess', successMessage, 'success');
            
            setTimeout(() => {
                currentToken = '';
                currentUserId = '';
                currentUsername = '';
                currentRole = '';
                showScreen('loginTypeDiv');
            }, 2000);
        } else {
            let errorMsg = ` Erro ao excluir conta: `;
            if (result.status === 401) {
                errorMsg += 'Token inválido.';
            } else if (result.status === 403) {
                errorMsg += 'Acesso negado.';
            } else if (result.status === 404) {
                errorMsg += currentRole === 'company' ? 'Empresa não encontrada.' : 'Usuário não encontrado.';
            } else if (result.status === 409) {
                errorMsg += 'Não é possível excluir empresa com vagas ativas.';
            } else {
                errorMsg += result.data.detail || result.data.message || `Erro ${result.status}`;
            }
            setStatus('profileError', errorMsg, 'error');
        }
    } catch (e) {
        setStatus('profileError', ' Erro de comunicação ao excluir conta.', 'error');
    }
}

            async function conectar() {
                const ip = document.getElementById('ip').value;
                const porta = document.getElementById('porta').value;
                
                setStatus('status', 'Conectando...', 'info');

                try {
                    const result = await apiRequest('/api/conexao', {
                        method: 'POST',
                        body: JSON.stringify({ ip, porta })
                    });

                    if(result.success){
                        servidorBase = `http://${ip}:${porta}`;
                        setStatus('status', ' Conectado com sucesso!', 'success');
                        
                        if (!servidoresConhecidos.some(s => s.ip === ip && s.porta === porta)) {
                            servidoresConhecidos.push({ ip, porta });
                            localStorage.setItem('servidoresConhecidos', JSON.stringify(servidoresConhecidos));
                        }
                        
                        setTimeout(() => showScreen('loginTypeDiv'), 1000);
                    } else {
                        setStatus('status', ` Falha na conexão: ${result.data.detail}`, 'error');
                    }
                } catch(e){
                    setStatus('status', ' Erro: Não foi possível alcançar o servidor.', 'error');
                }
            }

            async function fazerLogin() {
                const username = document.getElementById('username_login').value;
                const password = document.getElementById('password_login').value;
                
                setStatus('loginStatus', ' Tentando login...', 'info');

                try {
                    const result = await apiRequest('/api/login', {
                        method: 'POST',
                        body: JSON.stringify({username, password})
                    });
                    
                    if(result.success){
                        currentToken = result.data.token;
                        
                        const payload = decodificarJWT(currentToken);
                        currentUserId = payload.sub;
                        currentUsername = payload.username;
                        currentRole = payload.role;
                        
                        setStatus('loginStatus', ' Login realizado com sucesso!', 'success');
                        document.getElementById('welcomeUser').textContent = `Olá, ${currentUsername}`;
                        document.getElementById('userRole').textContent = `Tipo: ${currentRole === 'company' ? 'Empresa' : 'Usuário'}`;
                        document.getElementById('serverInfo').textContent = `Servidor: ${servidorBase}`;
                        
                        setTimeout(() => {
                            showScreen('homePage');
                            showSection('homeSection');
                            atualizarHomeSection();
                        }, 1000);
                    } else {
                        const msg = result.data.detail?.message || result.data.detail || `Erro ${result.status}`;
                        setStatus('loginStatus', ` Falha no Login: ${msg}`, 'error');
                    }
                } catch(e){
                    setStatus('loginStatus', ' Erro de comunicação durante o login.', 'error');
                }
            }
            
            async function carregarPerfil() {
                hideStatus('profileError');
                hideStatus('profileSuccess');
                document.getElementById('profileLoading').style.display = 'block';
                document.getElementById('userProfileContent').style.display = 'none';
                document.getElementById('companyProfileContent').style.display = 'none';

                try {
                    let result;
                    
                    // Para empresas, usa o endpoint específico do protocolo
                    if (currentRole === 'company') {
                        result = await apiRequest(`/api/companies/${currentUserId}`);
                    } else {
                        result = await apiRequest('/api/perfil');
                    }
                    
                    if(result.success){
                        if (currentRole === 'company') {
                            // Atualizar campos da empresa com validação
                            if (!result.data.name || !result.data.business) {
                                console.warn(' Dados incompletos recebidos do servidor');
                            }
                            
                            document.getElementById('profileTitle').textContent = 'Perfil da Empresa';
                            document.getElementById('companyProfileName').textContent = result.data.name || '-';
                            document.getElementById('companyProfileBusiness').textContent = result.data.business || '-';
                            document.getElementById('companyProfileUsername').textContent = result.data.username || '-';
                            document.getElementById('companyProfileAddress').textContent = 
                                `${result.data.street || ''}, ${result.data.number || ''} - ${result.data.city || ''}, ${result.data.state || ''}`;
                            document.getElementById('companyProfilePhone').textContent = result.data.phone || 'Não informado';
                            document.getElementById('companyProfileEmail').textContent = result.data.email || 'Não informado';
                            
                            // Atualizar campos de edição da empresa
                            document.getElementById('editCompanyName').value = result.data.name || '';
                            document.getElementById('editBusiness').value = result.data.business || '';
                            document.getElementById('editStreet').value = result.data.street || '';
                            document.getElementById('editNumber').value = result.data.number || '';
                            document.getElementById('editCity').value = result.data.city || '';
                            document.getElementById('editState').value = result.data.state || '';
                            document.getElementById('editCompanyPhone').value = result.data.phone || '';
                            document.getElementById('editCompanyEmail').value = result.data.email || '';
                            document.getElementById('editCompanyPassword').value = '';
                            
                            // Atualizar dados originais da empresa
                            originalData = {
                                name: result.data.name || '',
                                business: result.data.business || '',
                                street: result.data.street || '',
                                number: result.data.number || '',
                                city: result.data.city || '',
                                state: result.data.state || '',
                                phone: result.data.phone || '',
                                email: result.data.email || '',
                                password: ''
                            };
                            
                            document.getElementById('companyProfileContent').style.display = 'block';
                        } else {
                            // Atualizar campos do usuário
                            document.getElementById('profileTitle').textContent = 'Meu Perfil';
                            document.getElementById('profileName').textContent = result.data.name || '-';
                            document.getElementById('profileUsername').textContent = result.data.username || '-';
                            document.getElementById('profileEmail').textContent = result.data.email || 'Não informado';
                            document.getElementById('profilePhone').textContent = result.data.phone || 'Não informado';
                            document.getElementById('profileExperience').textContent = result.data.experience || 'Não informado';
                            document.getElementById('profileEducation').textContent = result.data.education || 'Não informado';
                            
                            // Atualizar campos de edição do usuário
                            document.getElementById('editName').value = result.data.name || '';
                            document.getElementById('editEmail').value = result.data.email || '';
                            document.getElementById('editPhone').value = result.data.phone || '';
                            document.getElementById('editExperience').value = result.data.experience || '';
                            document.getElementById('editEducation').value = result.data.education || '';
                            document.getElementById('editPassword').value = '';
                            
                            // Atualizar dados originais do usuário
                            originalData = {
                                name: result.data.name || '',
                                email: result.data.email || '',
                                phone: result.data.phone || '',
                                experience: result.data.experience || '',
                                education: result.data.education || '',
                                password: ''
                            };
                            
                            document.getElementById('userProfileContent').style.display = 'block';
                        }
                        
                        document.getElementById('profileLoading').style.display = 'none';
                    } else {
                        const msg = result.data.detail?.message || result.data.detail || `Erro ${result.status}`;
                        setStatus('profileError', ` Erro ao carregar perfil: ${msg}`, 'error');
                        document.getElementById('profileLoading').style.display = 'none';
                    }
                } catch(e) {
                    setStatus('profileError', ' Erro de comunicação ao carregar perfil.', 'error');
                    document.getElementById('profileLoading').style.display = 'none';
                }
            }
            
            async function fazerCadastroUsuario() {
                const data = {
                    name: document.getElementById('name_reg').value.trim(),
                    username: document.getElementById('username_reg').value.trim(),
                    password: document.getElementById('password_reg').value,
                    email: document.getElementById('email_reg').value.trim() || undefined,
                    phone: document.getElementById('phone_reg').value.trim() || undefined,
                    experience: document.getElementById('experience_reg').value.trim() || undefined,
                    education: document.getElementById('education_reg').value.trim() || undefined,
                };

                Object.keys(data).forEach(key => data[key] === undefined && delete data[key]);
                
                setStatus('registerUserStatus', ' Tentando cadastro...', 'info');

                try {
                    const result = await apiRequest('/api/users', {
                        method: 'POST',
                        body: JSON.stringify(data)
                    });
                    
                    if (result.status === 201 || result.status === 200) {
                        setStatus('registerUserStatus', ' Cadastro realizado com sucesso! Faça login.', 'success');
                        setTimeout(() => showScreen('loginTypeDiv'), 2000);
                    } else {
                        let errorMsg = ` Erro no cadastro: `;
                        if (result.status === 409) {
                            errorMsg += result.data.message || 'Conflito de dados';
                        } else if (result.status === 422) {
                            errorMsg += 'Dados inválidos';
                        } else {
                            errorMsg += result.data.detail || result.data.message || `Erro ${result.status}`;
                        }
                        setStatus('registerUserStatus', errorMsg, 'error');
                    }
                } catch(e) {
                    setStatus('registerUserStatus', ' Erro de comunicação ao tentar cadastrar.', 'error');
                }
            }

            async function fazerCadastroEmpresa() {
                const data = {
                    name: document.getElementById('company_name').value.trim(),
                    business: document.getElementById('company_business').value.trim(),
                    username: document.getElementById('company_username').value.trim(),
                    password: document.getElementById('company_password').value,
                    street: document.getElementById('company_street').value.trim(),
                    number: document.getElementById('company_number').value.trim(),
                    city: document.getElementById('company_city').value.trim(),
                    state: document.getElementById('company_state').value,
                    phone: document.getElementById('company_phone').value.trim(),
                    email: document.getElementById('company_email').value.trim(),
                };
                
                setStatus('registerCompanyStatus', ' Cadastrando empresa...', 'info');

                try {
                    const result = await apiRequest('/api/companies', {
                        method: 'POST',
                        body: JSON.stringify(data)
                    });
                    
                    if (result.status === 201 || result.status === 200) {
                        setStatus('registerCompanyStatus', ' Empresa cadastrada com sucesso! Faça login.', 'success');
                        setTimeout(() => showScreen('loginTypeDiv'), 2000);
                    } else {
                        let errorMsg = ` Erro no cadastro: `;
                        if (result.status === 409) {
                            errorMsg += result.data.message || 'Conflito de dados (nome, usuário ou email já existe)';
                        } else if (result.status === 422) {
                            errorMsg += 'Dados inválidos';
                        } else {
                            errorMsg += result.data.detail || result.data.message || `Erro ${result.status}`;
                        }
                        setStatus('registerCompanyStatus', errorMsg, 'error');
                    }
                } catch(e) {
                    setStatus('registerCompanyStatus', ' Erro de comunicação ao tentar cadastrar.', 'error');
                }
            }

            async function logout() {
                try {
                    const result = await apiRequest('/api/logout', {
                        method: 'POST'
                    });
                    
                    //  CORREÇÃO: Só limpa estado se logout for bem-sucedido
                    if (result.success) {
                        currentToken = '';
                        currentUserId = '';
                        currentUsername = '';
                        currentRole = '';
                        isEditMode = false;
                        showScreen('loginTypeDiv');
                    } else {
                        alert('Erro no logout: ' + (result.data.detail || result.data.message));
                    }
                } catch(e) {
                    alert('Erro de comunicação durante logout');
                }
            }

            // Funções para gerenciar servidores
            function atualizarListaServidores() {
                const serverList = document.getElementById('serverList');
                serverList.innerHTML = '';
                
                if (servidoresConhecidos.length === 0) {
                    serverList.innerHTML = '<div class="text-muted">Nenhum servidor cadastrado</div>';
                    return;
                }
                
                servidoresConhecidos.forEach((servidor, index) => {
                    const serverElement = document.createElement('div');
                    serverElement.className = 'profile-field';
                    serverElement.innerHTML = `
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <div>
                                <strong>${servidor.ip}:${servidor.porta}</strong>
                                ${servidorBase === `http://${servidor.ip}:${servidor.porta}` ? '<span style="color: var(--success); margin-left: 10px;"> Conectado</span>' : ''}
                            </div>
                            <div>
                                <button class="btn btn-primary btn-small" onclick="conectarServidor('${servidor.ip}', '${servidor.porta}')">
                                    Conectar
                                </button>
                                <button class="btn btn-outline btn-small" onclick="removerServidor(${index})">
                                    Remover
                                </button>
                            </div>
                        </div>
                    `;
                    serverList.appendChild(serverElement);
                });
                
                document.getElementById('serverInfo').textContent = servidorBase ? `Servidor: ${servidorBase}` : 'Não conectado';
            }

            async function conectarServidor(ip, porta) {
                const result = await apiRequest('/api/conexao', {
                    method: 'POST',
                    body: JSON.stringify({ ip, porta })
                });
                
                if (result.success) {
                    servidorBase = `http://${ip}:${porta}`;
                    setStatus('status', ' Conectado com sucesso!', 'success');
                    showScreen('loginTypeDiv');
                    atualizarListaServidores();
                } else {
                    alert(` Erro: ${result.data.detail}`);
                }
            }

            function adicionarServidor() {
                const ip = document.getElementById('newServerIp').value.trim();
                const porta = document.getElementById('newServerPort').value.trim();
                
                if (!ip || !porta) {
                    alert('Preencha IP e porta');
                    return;
                }
                
                if (!servidoresConhecidos.some(s => s.ip === ip && s.porta === porta)) {
                    servidoresConhecidos.push({ ip, porta });
                    localStorage.setItem('servidoresConhecidos', JSON.stringify(servidoresConhecidos));
                    atualizarListaServidores();
                    
                    document.getElementById('newServerIp').value = '';
                    document.getElementById('newServerPort').value = '8000';
                    
                    alert('Servidor adicionado com sucesso!');
                } else {
                    alert('Este servidor já está na lista!');
                }
            }

            function removerServidor(index) {
                if (confirm('Deseja remover este servidor da lista?')) {
                    servidoresConhecidos.splice(index, 1);
                    localStorage.setItem('servidoresConhecidos', JSON.stringify(servidoresConhecidos));
                    atualizarListaServidores();
                }
            }

            window.onclick = function(event) {
                const modal = document.getElementById('deleteModal');
                if (event.target === modal) {
                    hideDeleteModal();
                }
            }

            // Inicialização
            document.addEventListener('DOMContentLoaded', function() {
                atualizarListaServidores();
                
                if (servidoresConhecidos.length > 0) {
                    const primeiro = servidoresConhecidos[0];
                    document.getElementById('ip').value = primeiro.ip;
                    document.getElementById('porta').value = primeiro.porta;
                }
            });
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=21000)  