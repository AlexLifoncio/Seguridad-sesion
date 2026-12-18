from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from SessionDBManager import obtenerSession
from ValidacionSeguridad import iniciarsesion_jwt, verificar_jwt_token
from models import Producto
from usuario import CredencialUsuario

app = FastAPI(title="Seguridad JWT")


@app.post("/login")
def login(cred: CredencialUsuario, db: Session = Depends(obtenerSession)):
    validacion_usuario = iniciarsesion_jwt(cred, db)
    if validacion_usuario["status"] == True:
        return {"token": validacion_usuario["token"], "tipo": "bearer"}
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales invalidas"
        )


@app.post("/registrar")
def registrar(data: Producto, autenticacion: dict = Depends(verificar_jwt_token)):
    return {"mensaje": "producto registrado", "usuario": autenticacion["login"]}


@app.get("/perfil")
def perfil(autenticacion: dict = Depends(verificar_jwt_token)):
    return {
        "idusuario": autenticacion["sub"],
        "login": autenticacion["login"],
        "emitido": autenticacion["iat"],
        "expira": autenticacion["exp"]
    }
