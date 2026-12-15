from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from models import Producto
from ValidacionSeguridad import verificar_usuario_basic_auth
import secrets

app = FastAPI(title="Ejemplo Basic Auth")
security = HTTPBasic()

@app.get("/consulta")
def consulta(data : Producto , autenticacion = Depends(verificar_usuario_basic_auth)):
    if autenticacion == True:
        return {"mensaje":f"producto consultado {data.nombre}"}
    else:
        return {"mensaje": "usuario no autenticado"}
    