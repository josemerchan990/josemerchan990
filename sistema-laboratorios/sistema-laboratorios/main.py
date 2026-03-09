from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, ForeignKey, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker, Session, relationship
from datetime import datetime, timedelta
from typing import List, Annotated
from passlib.context import CryptContext
from jose import JWTError, jwt

# --- CONFIGURACIÓN DE SEGURIDAD ---
SECRET_KEY = "MI_LLAVE_SUPER_SECRETA_123"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# 1. Configuración de Base de Datos
SQLALCHEMY_DATABASE_URL = "sqlite:///./laboratorios.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# ==========================================
# 2. MODELOS DE BASE DE DATOS (TABLAS)
# ==========================================
class Role(Base):
    __tablename__ = "roles"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True)
    usuarios = relationship("User", back_populates="rol")

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    password = Column(String)
    role_id = Column(Integer, ForeignKey("roles.id"))
    rol = relationship("Role", back_populates="usuarios")
    reservas = relationship("Reservation", back_populates="usuario")

class Laboratory(Base):
    __tablename__ = "laboratories"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True)
    status = Column(String, default="Operativo") 
    equipos = relationship("InventoryAsset", back_populates="laboratorio")
    reservas = relationship("Reservation", back_populates="laboratorio")

class InventoryAsset(Base):
    __tablename__ = "inventory_assets"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    asset_type = Column(String) 
    sku = Column(String, unique=True, index=True, nullable=True)
    status = Column(String, default="Operativo") 
    lab_id = Column(Integer, ForeignKey("laboratories.id")) 
    laboratorio = relationship("Laboratory", back_populates="equipos")

class Reservation(Base):
    __tablename__ = "reservations"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    lab_id = Column(Integer, ForeignKey("laboratories.id"))
    start_time = Column(DateTime)
    end_time = Column(DateTime)
    status = Column(String, default="Confirmada")
    purpose = Column(String)
    usuario = relationship("User", back_populates="reservas")
    laboratorio = relationship("Laboratory", back_populates="reservas")

class ReservationAsset(Base):
    __tablename__ = "reservation_assets"
    id = Column(Integer, primary_key=True, index=True)
    reservation_id = Column(Integer, ForeignKey("reservations.id"))
    asset_id = Column(Integer, ForeignKey("inventory_assets.id"))

Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

# ==========================================
# 3. UTILIDADES DE SEGURIDAD Y ROLES
# ==========================================
def crear_token_acceso(data: dict):
    para_encriptar = data.copy()
    expira = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    para_encriptar.update({"exp": expira})
    return jwt.encode(para_encriptar, SECRET_KEY, algorithm=ALGORITHM)

# ¡ACTUALIZADO! Ahora busca al usuario completo en la base de datos
def obtener_usuario_actual(token: Annotated[str, Depends(oauth2_scheme)], db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None: raise HTTPException(status_code=401, detail="Token inválido")
    except JWTError:
        raise HTTPException(status_code=401, detail="No se pudo validar el acceso")
    
    usuario = db.query(User).filter(User.email == email).first()
    if usuario is None:
        raise HTTPException(status_code=401, detail="Usuario no encontrado")
    return usuario

# --- NUEVOS GUARDIANES ---
def verificar_admin(usuario: User = Depends(obtener_usuario_actual)):
    if usuario.rol.name != "Admin":
        raise HTTPException(status_code=403, detail="Acceso denegado: Se requiere rol de Administrador.")
    return usuario

def verificar_supervisor(usuario: User = Depends(obtener_usuario_actual)):
    if usuario.rol.name not in ["Admin", "Supervisor"]:
        raise HTTPException(status_code=403, detail="Acceso denegado: Se requiere rol de Supervisor o Administrador.")
    return usuario

# ==========================================
# 4. ESQUEMAS
# ==========================================
class UsuarioCreate(BaseModel):
    email: str
    password: str
    role_name: str

class Token(BaseModel):
    access_token: str
    token_type: str

class LabCreate(BaseModel):
    name: str
    status: str = "Operativo"

class AssetCreate(BaseModel):
    name: str
    asset_type: str
    sku: str | None = None 
    status: str = "Operativo"
    lab_id: int

class ReservationCreate(BaseModel):
    user_id: int
    lab_id: int
    start_time: datetime
    end_time: datetime
    purpose: str
    requested_assets: List[int] = []

class CheckoutRequest(BaseModel):
    reported_equipment: List[int] = []

# ==========================================
# 5. APLICACIÓN Y RUTAS
# ==========================================
app = FastAPI(title="API de Laboratorios - 100% Protegida")

@app.get("/crear-roles")
def crear_roles(db: Session = Depends(get_db)):
    for nombre in ["Admin", "Supervisor", "Usuario"]:
        if not db.query(Role).filter(Role.name == nombre).first():
            db.add(Role(name=nombre))
    db.commit()
    return {"mensaje": "Roles listos."}

@app.post("/login", response_model=Token)
def login(form_data: Annotated[OAuth2PasswordRequestForm, Depends()], db: Session = Depends(get_db)):
    usuario = db.query(User).filter(User.email == form_data.username).first()
    if not usuario or not pwd_context.verify(form_data.password, usuario.password):
        raise HTTPException(status_code=400, detail="Correo o contraseña incorrectos")
    token = crear_token_acceso(data={"sub": usuario.email})
    return {"access_token": token, "token_type": "bearer"}

@app.post("/usuarios/")
def crear_usuario(usuario: UsuarioCreate, db: Session = Depends(get_db)):
    rol = db.query(Role).filter(Role.name == usuario.role_name).first()
    if not rol: raise HTTPException(status_code=404, detail="Rol no existe.")
    hashed_password = pwd_context.hash(usuario.password)
    nuevo_usuario = User(email=usuario.email, password=hashed_password, role_id=rol.id)
    db.add(nuevo_usuario)
    db.commit()
    return {"mensaje": f"Usuario {usuario.email} registrado y protegido."}

@app.get("/perfil/yo")
def ver_mi_perfil(usuario: User = Depends(obtener_usuario_actual)):
    return {"mensaje": f"Bienvenido {usuario.email}, tu rol en el sistema es: {usuario.rol.name}"}

# --- RUTAS PROTEGIDAS CON ROLES ---

# Solo ADMIN puede crear laboratorios
@app.post("/laboratorios/")
def crear_laboratorio(lab: LabCreate, db: Session = Depends(get_db), admin: User = Depends(verificar_admin)):
    nuevo_lab = Laboratory(name=lab.name, status=lab.status)
    db.add(nuevo_lab)
    db.commit()
    db.refresh(nuevo_lab) 
    return {"mensaje": f"Laboratorio '{nuevo_lab.name}' creado por Admin {admin.email}."}

# Solo ADMIN puede registrar equipos
@app.post("/inventario/")
def crear_equipo(equipo: AssetCreate, db: Session = Depends(get_db), admin: User = Depends(verificar_admin)):
    nuevo_equipo = InventoryAsset(**equipo.dict())
    db.add(nuevo_equipo)
    db.commit()
    return {"mensaje": f"Equipo '{equipo.name}' registrado exitosamente."}

# CUALQUIERA (con login) puede hacer una reserva
@app.post("/reservas/")
def crear_reserva(reserva: ReservationCreate, db: Session = Depends(get_db), usuario: User = Depends(obtener_usuario_actual)):
    colision = db.query(Reservation).filter(
        Reservation.lab_id == reserva.lab_id, Reservation.status == "Confirmada",
        Reservation.start_time < reserva.end_time, Reservation.end_time > reserva.start_time
    ).first()
    if colision: raise HTTPException(status_code=409, detail="Conflicto de horario.")

    nueva_reserva = Reservation(**reserva.dict(exclude={'requested_assets'}))
    db.add(nueva_reserva)
    db.commit()
    db.refresh(nueva_reserva)

    for asset_id in reserva.requested_assets:
        db.add(ReservationAsset(reservation_id=nueva_reserva.id, asset_id=asset_id))
    db.commit()
    return {"mensaje": "Reserva confirmada exitosamente."}

# Solo SUPERVISOR (o Admin) puede hacer Check-in
@app.patch("/reservas/{reserva_id}/checkin")
def realizar_checkin(reserva_id: int, db: Session = Depends(get_db), supervisor: User = Depends(verificar_supervisor)):
    reserva = db.query(Reservation).filter(Reservation.id == reserva_id).first()
    if not reserva or reserva.status != "Confirmada":
        raise HTTPException(status_code=400, detail="No se puede dar acceso.")
    reserva.status = "En Progreso"
    db.commit()
    return {"mensaje": "Check-in exitoso."}

# Solo SUPERVISOR (o Admin) puede hacer Check-out
@app.patch("/reservas/{reserva_id}/checkout")
def realizar_checkout(reserva_id: int, datos: CheckoutRequest, db: Session = Depends(get_db), supervisor: User = Depends(verificar_supervisor)):
    reserva = db.query(Reservation).filter(Reservation.id == reserva_id).first()
    if not reserva or reserva.status != "En Progreso":
        raise HTTPException(status_code=400, detail="No se puede finalizar.")
    reserva.status = "Completada"
    
    for asset_id in datos.reported_equipment:
        equipo = db.query(InventoryAsset).filter(InventoryAsset.id == asset_id).first()
        if equipo: equipo.status = "Dañado"
    db.commit()
    return {"mensaje": "Check-out exitoso."}

@app.get("/laboratorios/")
def listar_laboratorios(db: Session = Depends(get_db), usuario: User = Depends(obtener_usuario_actual)):
    laboratorios = db.query(Laboratory).all()
    return laboratorios
