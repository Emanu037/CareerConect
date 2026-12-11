# CareerConnect - Oferta e busca de empregos API
Aplicação cliente-servidor desenvolvida com **FastAPI** para cadastro, autenticação e gerenciamento de perfis de **usuários (candidatos)** e **empresas**, estruturada com comunicação HTTP entre cliente e servidor, validação de dados e autenticação via **JWT**.

O sistema é dividido em dois módulos principais:

* **Servidor (`BuscaEmpregos-Server`):** recebe as requisições da aplicação, valida entradas e regras de formato com **Pydantic**, autentica credenciais com hash de senha em **bcrypt** (`passlib`), emite e valida tokens **JWT** (`HS256`) e persiste os dados em banco relacional **SQLite** (`busca_empregos.db`) via **SQLAlchemy** (`User` e `Company`).
* **Cliente (`CareerConnect Client`):** disponibiliza a interface web e as rotas intermediárias (`/api/*`) que se conectam dinamicamente ao servidor configurado (IP e porta), gerenciando o fluxo de login, logout, consulta de status e controle de permissões na sessão.

## Funcionalidades Principais

* **Conexão dinâmica com o servidor:** configuração de endereço e porta do backend pelo cliente e verificação do status da conexão.
* **Autenticação e controle de acesso:** login e logout com tokens `Bearer`, validação de expiração, controle de perfis (`user` e `company`) e restrição de acesso aos próprios recursos.
* **Gestão de usuários:** cadastro, consulta, atualização de perfil e exclusão de conta.
* **Gestão de empresas:** cadastro, leitura, atualização de dados cadastrais e exclusão de conta.
* **Validação de protocolo:** tratamento padronizado de erros de validação (`422`), conflitos de unicidade (`409`), autenticação (`401`), permissão (`403`) e recursos não encontrados (`404`).

---

Guia de Instalação e Execução do Projeto
------------------------------------------------------------

1. Pré-requisitos

Antes de iniciar, é necessário ter instalado no computador:

- Python 3.11 ou superior
- Visual Studio Code (ou outro editor de código)
- Permissão para execução de scripts PowerShell

------------------------------------------------------------

2. Clonar ou copiar o projeto

Copie a pasta completa do projeto busca_empregos_api para o computador onde será executado.

------------------------------------------------------------

3. Criar o ambiente virtual (se ainda não existir)

Abra o terminal PowerShell na pasta do projeto e execute:

python -m venv venv

------------------------------------------------------------

4. Ativar o ambiente virtual

.
env\Scripts\Activate.ps1

Caso apareça o aviso de segurança "Deseja executar este script?", escolha: R

Para liberar permanentemente o script, execute uma vez:
Unblock-File "venv\Scripts\Activate.ps1"

------------------------------------------------------------

5. Instalar as dependências

Com o ambiente virtual ativo, execute:

pip install -r requirements.txt

Isso instalará todas as bibliotecas necessárias (FastAPI, Uvicorn, PyJWT, SQLAlchemy, bcrypt, etc).

------------------------------------------------------------

6. Executar o servidor

Na pasta "servidor" do projeto abra o terminal e execute:

python -m uvicorn main:app --reload

Se o servidor iniciar corretamente, aparecerá algo como:

INFO:     Uvicorn running on http://127.0.0.1:8000

------------------------------------------------------------

7. Executar o cliente

Na pasta "cliente" do projeto abra o terminal e execute:

uvicorn cliente:app --host 0.0.0.0 --port 3000

Se o servidor iniciar corretamente, aparecerá algo como:

INFO:     Uvicorn running on http://127.0.0.1:3000

------------------------------------------------------------

