from pydantic import BaseModel
 
class CredencialUsuario(BaseModel):
    codigologin:str
    clave:str
    