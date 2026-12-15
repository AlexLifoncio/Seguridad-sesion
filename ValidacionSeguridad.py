from fastapi.security import HTTPBasicCredentials,HTTPBasic
from fastapi import Depends, HTTPException,status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import hashlib
import uuid 
from SessionDBManager import obtenerSession
from sqlalchemy import text
from sqlalchemy.orm import Session
from usuario import CredencialUsuario
security = HTTPBasic()
BearerToken = HTTPBearer()

def iniciarsesion(datos:CredencialUsuario, db: Session):
    
    if datos != None:
        #rutina para encriptar la clave con hash de la base de datos
        clave_encriptada = hashlib.sha256(datos.clave.encode("utf-8")).hexdigest()
        datos.clave = clave_encriptada
        
    sql = """
        select * from usuario where login=:param_login and clave=:param_clave
    """
    parametros = {
        "param_login":datos.codigologin,
        "param_clave":datos.clave
    }
    usuario = db.execute(text(sql),parametros).mappings().first()
    
    #el usuario existe y genera un token  el cual sera insertado en la base
    #de datos para verificar en futuras operaciones
    if usuario != None:
        codigo_token = uuid.uuid4().hex
        sql_insert = """
                insert into tokens 
                (idtoken,idusuario,fechaemision,fechaexpiracion)
                values
                (:param_idtoken,:param_idusuario,CURRENT_TIMESTAMP,DATE_ADD(CURRENT_TIMESTAMP, INTERVAL 10 MINUTE))
            """
        parametros_insert ={
            "param_idtoken":codigo_token,    
            "param_idusuario" : usuario.idusuario
        }
        db.execute(text(sql_insert),parametros_insert)
        db.commit()
        return {
            "status":True,
            "token":codigo_token
        }
    else:
        return { 
             "status": False,
             "token" : None
            }
        
def existeToken(token:str, db: Session):
    if token == None:
        return None
    if token == "":
        return None
    
    sql = """
            select * from tokens where idtoken=:param_idtoken
        """
    parametros = {
            "param_idtoken":token
        }
    dato_token = db.execute(text(sql),parametros).mappings().first()
    
    return (dato_token != None)
    
def verificar_usuario_basic_auth(credenciales : HTTPBasicCredentials = Depends(security)):
    #esto es un ejemplo , asi no debe ser en produccion
    
    usuario = credenciales.username
    clave = credenciales.password
    
    if usuario == "admin" and clave == "elitec":
        return True
    else:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Usuario no autorizado",
            headers={'WWW-Authenticate':"Basic"}
         )
        
        
def verificar_bearer_token(credenciales : HTTPAuthorizationCredentials = Depends(BearerToken), db: Session = Depends(obtenerSession)):
    verificado = credenciales.credentials
    if existeToken(verificado, db) == True:
        return True
    else:
        raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Usuario no autorizado",
                    headers={'WWW-Authenticate':"Bearer-token"}
                 )
