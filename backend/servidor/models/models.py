from sqlalchemy import Column, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, index=True)
    name = Column(String(150), nullable=False)
    username = Column(String(20), unique=True, index=True, nullable=False)
    password = Column(String(128), nullable=False)  # Suporta hash bcrypt
    role = Column(String, default="user", nullable=False)

    email = Column(String(150), unique=True, index=True, nullable=True)
    phone = Column(String(14), nullable=True)
    experience = Column(String(600), nullable=True)
    education = Column(String(600), nullable=True)
    
    def __repr__(self):
        return f"<User(id='{self.id}', username='{self.username}')>"
