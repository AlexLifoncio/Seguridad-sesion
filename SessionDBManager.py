from typing import Annotated
from fastapi import FastAPI, Depends
from pydantic import BaseModel , ConfigDict
from sqlalchemy import Integer,String,create_engine, URL
from sqlalchemy.orm import DeclarativeBase,Mapped,Session, mapped_column,sessionmaker
from dotenv import load_dotenv
import os

load_dotenv()

db = URL.create(
    drivername="mysql+pymysql" ,
    username= os.environ['USUARIO'],
    password=os.environ['CLAVE'],
    host=os.environ['SERVIDOR'],
    port=os.environ['PUERTO'],
    database=os.environ['BASEDATOS']
    )

engine = create_engine(db)
sessionlocal = sessionmaker(bind=engine)

def obtenerSession():
    with sessionlocal() as session:
        yield session

SessionDB = Annotated[Session, Depends(obtenerSession)]