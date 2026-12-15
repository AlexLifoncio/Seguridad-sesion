import secrets
from typing import Annotated

from fastapi import Depends,FastAPI, HTTPException,status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from ValidacionSeguridad import verificar_bearer_token, iniciarsesion
from models import Producto
from usuario import CredencialUsuario

from SessionDBManager import obtenerSession
from sqlalchemy.orm import Session

app = FastAPI(title="Seguridad Bearer token")

@app.post("/login")
def login(cred:CredencialUsuario, db: Session = Depends(obtenerSession)):
    validacion_usuario = iniciarsesion(cred, db)
    if validacion_usuario['status'] == True:
        return {"token": validacion_usuario['token']}
    else:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

@app.post("/registrar")
def registrar(data:Producto, 
              autenticacion = Depends(verificar_bearer_token)):
    if autenticacion == True:
        return {"mensaje":"producto registrado"}
    else:
        return {"mensaje": "credenciales no validadas"}