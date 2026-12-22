# main.py (PostgreSQL + SQLAlchemy AsyncSession) — REPARADO

from datetime import datetime, timedelta, timezone, date
import asyncio
import logging
import os
import secrets
import hashlib
import uuid
import json
import string
import jwt
from jose import jwt, JWTError
from jose.exceptions import ExpiredSignatureError
import smtplib
from email.message import EmailMessage
from lxml import etree as _ecf_lxml
import xmlsec as _ecf_xmlsec
from sqlalchemy.orm import aliased
from sqlalchemy import  Integer
from cryptography import x509 as _ecf_x509
from cryptography.hazmat.primitives.asymmetric import rsa as _ecf_rsa

from pathlib import Path

from lxml import etree as _ecf_lxml

from OpenSSL import crypto as _ecf_crypto

from cryptography import x509 as _ecf_x509

from cryptography.hazmat.primitives import hashes as _ecf_hashes

from cryptography.hazmat.primitives.asymmetric import rsa as _ecf_rsa

from cryptography.hazmat.primitives.serialization import Encoding as _ecf_encoding

from dotenv import load_dotenv
from dateutil.relativedelta import relativedelta
from sqlalchemy.dialects.postgresql import insert
from fastapi import FastAPI, Request, Response, Depends, HTTPException, status, Form, Query, WebSocket, UploadFile, File, Cookie, Header, BackgroundTasks
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import text
from sqlalchemy import (
    select,
    and_,
    or_,
    func,
    case,
    asc,
    update,
    cast,
    String,
    BigInteger
)

from sqlalchemy.exc import DBAPIError, IntegrityError
import base64
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse, JSONResponse
from starlette.middleware.cors import CORSMiddleware
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from starlette.middleware.trustedhost import TrustedHostMiddleware
from dateutil import parser
from passlib.context import CryptContext
import random
from zoneinfo import ZoneInfo
from fastapi import WebSocket, WebSocketDisconnect

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.serialization.pkcs12 import load_key_and_certificates
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto"
)



from config import (
    APP_ENV,
    IS_PROD,
    JWT_SECRET,
    JWT_ALGORITHM,
    ACCESS_MINUTES,
    REFRESH_DAYS,
    PAYPAL_BASE_URL,
    PAYPAL_CLIENT_ID,
    PAYPAL_CLIENT_SECRET,
    PAYPAL_RETURN_URL,
    PAYPAL_CANCEL_URL,
    PAYPAL_WEBHOOK_ID,
    VERIFY_PAYPAL_WEBHOOKS,
    ALLOWED_ORIGINS,
    ALLOWED_HOSTS,
    MAX_BODY_BYTES,
    VAPID_PUBLIC_KEY,
    VAPID_PRIVATE_KEY,
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USER,
    SMTP_APP_PASSWORD,
    EMAIL_FROM,
    validate_settings,
)

from security_middleware import SecurityHeadersMiddleware, RequestIdMiddleware, MaxBodySizeMiddleware
from rate_limit import TokenBucketLimiter
from pydantic import BaseModel
from typing import Optional
from urllib.parse import urlparse, parse_qs
import httpx
import re
# APLICACION
from models import Planes, PaypalEnv, License, PaypalWebhookEvent, Company, User, WebSession, PushSubscription, CajaConfig, CajaMovimiento, Venta, Caja, Producto, UnidadMedida, Rol, RolPermiso, UsuarioRol, MetodoPago, Cliente, Suplidor
from models import Compra, CompraDetalle, VentaDetalle, Pago, HistorialStock, Devolucion, DevolucionDetalle, Cotizacion, CotizacionDetalle, Descuento, DescuentoCliente, DescuentoCondicion, DescuentoDia, DescuentoProducto
from models import PushNotification
from models import SecuenciaECF, EcfFirmadorTicket, EcfRecepcionIntento, EcfAcuse, EcfRecibido, EcfCertificado, AuditoriaInventario, AuditoriaInventarioDetalle
from models import AlertaStock, AbonoCliente

# WEB
from models import ListaEspera, EmpresaDispositivo

from db import get_db, AsyncSessionLocal
from push_notifications import enviar_notificacion_entrada_stock

validate_settings()

# loggings
logging.basicConfig(level=(logging.INFO if IS_PROD else logging.DEBUG))
logger = logging.getLogger("factuplus")

# FastAPI (docs off in prod)
_docs = None if IS_PROD else "/docs"
_redoc = None if IS_PROD else "/redoc"
app = FastAPI(title="FACTUPLUS Licensing API", docs_url=_docs, redoc_url=_redoc)

# Browser sessions have a sliding inactivity window.  Refresh tokens are opaque
# and server-side, unlike the separate licence refresh-token mechanism above.
WEB_ACCESS_MINUTES = 15
WEB_IDLE_TIMEOUT = timedelta(hours=24)
# Writing activity on every request creates needless database churn.  A touch
# every five minutes is enough to keep an active browser session alive.
WEB_ACTIVITY_TOUCH_INTERVAL = timedelta(minutes=5)

def web_access_cookie_name() -> str:
    return "__Host-fp_access" if IS_PROD else "fp_access"

def web_refresh_cookie_name() -> str:
    return "__Host-fp_refresh" if IS_PROD else "fp_refresh"

def set_web_access_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=web_access_cookie_name(), value=token, httponly=True,
        secure=IS_PROD, samesite="lax", path="/", max_age=WEB_ACCESS_MINUTES * 60,
    )

def set_web_refresh_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=web_refresh_cookie_name(), value=token, httponly=True,
        secure=IS_PROD, samesite="lax", path="/", max_age=int(WEB_IDLE_TIMEOUT.total_seconds()),
    )

def clear_web_auth_cookies(response: Response) -> None:
    for cookie_name in (web_access_cookie_name(), web_refresh_cookie_name()):
        response.delete_cookie(
            key=cookie_name, httponly=True, secure=IS_PROD,
            samesite="lax", path="/",
        )

def issue_web_access_token(user: User, session_id: uuid.UUID) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "user_id": str(user.id), "empresa_uuid": user.empresa_uuid,
            "usuario": user.usuario, "sid": str(session_id), "typ": "access",
            "iat": now, "exp": now + timedelta(minutes=WEB_ACCESS_MINUTES),
        }, JWT_SECRET, algorithm=JWT_ALGORITHM,
    )

@app.middleware("http")
async def enforce_web_session_inactivity(request: Request, call_next):
    """Enforce/reasonably throttle the sliding web-session idle timeout.

    It only applies to browser JWTs that carry ``sid``.  Licence API tokens and
    their refresh endpoints therefore keep their existing behaviour.
    """
    if request.url.path in {"/auth/login", "/auth/refresh", "/auth/logout"}:
        return await call_next(request)

    access_token = request.cookies.get(web_access_cookie_name())
    refresh_token = request.cookies.get(web_refresh_cookie_name())
    if not access_token:
        return await call_next(request)

    try:
        claims = jwt.decode(access_token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if claims.get("typ") != "access":
            return await call_next(request)
        if not claims.get("sid"):
            response = JSONResponse(status_code=401, content={"detail": "Sesión anterior no renovable; inicia sesión nuevamente"})
            clear_web_auth_cookies(response)
            return response
        session_id = uuid.UUID(claims["sid"])
        user_id = uuid.UUID(claims["user_id"])
    except (JWTError, ValueError, TypeError):
        # The endpoint still returns its normal 401 for a malformed/expired
        # access token; /auth/refresh is deliberately excluded above.
        return await call_next(request)

    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as session_db:
        session = await session_db.get(WebSession, session_id)
        if (
            not session or session.user_id != user_id or session.revoked_at is not None
            or session.last_activity_at <= now - WEB_IDLE_TIMEOUT
        ):
            response = JSONResponse(status_code=401, content={"detail": "Sesión expirada por inactividad"})
            clear_web_auth_cookies(response)
            return response

        # The conditional update makes concurrent requests safe and avoids a
        # write on normal high-frequency API traffic.
        if session.last_activity_at <= now - WEB_ACTIVITY_TOUCH_INTERVAL:
            result = await session_db.execute(
                update(WebSession)
                .where(
                    WebSession.id == session_id,
                    WebSession.revoked_at.is_(None),
                    WebSession.last_activity_at > now - WEB_IDLE_TIMEOUT,
                    WebSession.last_activity_at <= now - WEB_ACTIVITY_TOUCH_INTERVAL,
                )
                .values(last_activity_at=now)
            )
            if result.rowcount:
                await session_db.commit()

    response = await call_next(request)
    # Sliding the cookie lifetime prevents the browser from discarding a still
    # active session before the server-side inactivity limit is reached.
    if response.status_code < 400 and refresh_token:
        set_web_refresh_cookie(response, refresh_token)
    return response

# Middlewares
app.add_middleware(RequestIdMiddleware)
app.add_middleware(MaxBodySizeMiddleware, max_bytes=MAX_BODY_BYTES)
app.add_middleware(SecurityHeadersMiddleware, is_prod=IS_PROD)

# CORS (set ALLOWED_ORIGINS in env). If empty, do not enable permissive CORS.
if ALLOWED_ORIGINS:
    app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Internal-Key",
        "X-Request-Id",
        "X-CSRF-Token"
    ],
)

# Allowed hosts (recommended in prod). If empty, allow all.
if ALLOWED_HOSTS:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS) 


# Simple in-memory rate limiters (recommended to offload to WAF in production)
#  - sensitive endpoints: 1 req/sec with burst 10 per IP
limiter_sensitive = TokenBucketLimiter(rate_per_sec=1.0, burst=10)
#  - webhook: allow higher, but still avoid abuse
limiter_webhook = TokenBucketLimiter(rate_per_sec=5.0, burst=50)

def _client_ip(request: Request) -> str:
    # If behind proxy, ensure your proxy sets X-Forwarded-For correctly.
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def _rate_limit(request: Request, limiter: TokenBucketLimiter):
    ip = _client_ip(request)
    ok, retry = limiter.allow(ip)
    if not ok:
        raise HTTPException(status_code=429, detail="Too Many Requests", headers={"Retry-After": str(int(retry) + 1)})

APP_CANCEL = "luna://paypal/cancel"

print("ALLOWED_ORIGINS:", ALLOWED_ORIGINS)
print("ALLOWED_HOSTS:", ALLOWED_HOSTS)

async def verificar_token(
    token: str,
    db: AsyncSession
):

    try:

        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        user_id = token_data["user_id"]

        usuario_actual = (
            await db.execute(
                select(User).where(
                    User.id == user_id,
                    User.activo == True
                )
            )
        ).scalar_one_or_none()

        if not usuario_actual:

            raise HTTPException(
                status_code=401,
                detail="Usuario inválido"
            )

        return usuario_actual

    except JWTError:

        raise HTTPException(
            status_code=401,
            detail="Token inválido o expirado"
        )
# =========================
# MODELOS
# =========================
class ActivateRequest(BaseModel):
    licenseKey: str = Field(..., min_length=5)
    deviceId: str = Field(..., min_length=16)

class ActivateResponse(BaseModel):
    accessToken: str
    refreshToken: str
    token: str

class RefreshRequest(BaseModel):
    refreshToken: str = Field(..., min_length=10)
    deviceId: str = Field(..., min_length=16)

class RefreshResponse(BaseModel):
    accessToken: str
    refreshToken: str

class ValidateRequest(BaseModel):
    deviceId: str = Field(..., min_length=16)

@app.get("/health")
async def health():
    print("ENTRO A HEALTH")
    return {"ok": True}



# =========================
# INTERNAL AUTH (optional)
# =========================
INTERNAL_API_KEY = os.getenv("INTERNAL_API_KEY", "").strip()

def require_internal_key(x_internal_key: str = Header(default="")):
    """If INTERNAL_API_KEY is set, require X-Internal-Key header."""
    if INTERNAL_API_KEY:
        if not x_internal_key or x_internal_key != INTERNAL_API_KEY:
            raise HTTPException(status_code=403, detail="Forbidden")

# =========================
# HELPERS
# =========================
def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def issue_access_token(licenseKey: str, deviceId: str) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "licenseKey": licenseKey,
        "deviceId": deviceId,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ACCESS_MINUTES)).timestamp()),
        "typ": "access",
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def issue_refresh_token() -> str:
    return secrets.token_urlsafe(48)

async def ensure_license_ok(db: AsyncSession, licenseKey: str, deviceId: str) -> str:
    """
    Valida licencia en Postgres, aplica límite de dispositivos y registra/actualiza el device.
    Retorna license_id (UUID como str).
    """
    # 1) Buscar licencia
    res = await db.execute(
        text("""
            SELECT id, status, max_devices, expires_at
            FROM licenses
            WHERE license_key = :k
            LIMIT 1
        """),
        {"k": licenseKey},
    )
    lic = res.mappings().first()

    if not lic:
        raise HTTPException(status_code=401, detail="Licencia inválida")

    if lic["status"] != "active":
        raise HTTPException(status_code=403, detail="Licencia desactivada")

    # 1.1) Verificar expiración (UTC)
    exp_at = lic["expires_at"]
    if exp_at is not None:
        # Si viene naive, asumimos UTC (mejor que comparar naive con aware)
        if getattr(exp_at, "tzinfo", None) is None:
            exp_at = exp_at.replace(tzinfo=timezone.utc)

        if datetime.now(timezone.utc) >= exp_at:
            raise HTTPException(status_code=403, detail="Licencia expirada")

    license_id = lic["id"]
    max_devices = int(lic["max_devices"] or 1)

    # 2) Ver si el device existe
    res = await db.execute(
        text("""
            SELECT id, revoked
            FROM license_devices
            WHERE license_id = :lid AND device_id = :did
            LIMIT 1
        """),
        {"lid": license_id, "did": deviceId},
    )
    dev = res.mappings().first()

    if dev:
        if bool(dev["revoked"]):
            raise HTTPException(status_code=403, detail="Dispositivo revocado")

        await db.execute(
            text("""
                UPDATE license_devices
                SET last_seen_at = NOW()
                WHERE license_id = :lid AND device_id = :did
            """),
            {"lid": license_id, "did": deviceId},
        )
        await db.commit()
        return str(license_id)

    # 3) Contar devices activos
    res = await db.execute(
        text("""
            SELECT COUNT(*) AS c
            FROM license_devices
            WHERE license_id = :lid AND revoked = FALSE
        """),
        {"lid": license_id},
    )
    row = res.mappings().first()
    count_active = int(row["c"] or 0)

    if count_active >= max_devices:
        raise HTTPException(status_code=409, detail="Límite de dispositivos alcanzado")

    # 4) Insertar device nuevo
    device_row_id = str(uuid.uuid4())

    await db.execute(
        text("""
            INSERT INTO license_devices
              (id, license_id, device_id, first_activated_at, last_seen_at, revoked)
            VALUES
              (:id, :lid, :did, NOW(), NOW(), FALSE)
        """),
        {"id": device_row_id, "lid": license_id, "did": deviceId},
    )
    await db.commit()
    return str(license_id)

async def create_refresh_session(db: AsyncSession, license_id: str, deviceId: str) -> str:
    """
    Crea una sesión de refresh en license_sessions.
    FIX CLAVE: interval con multiplicación, no concatenación de strings.
    """
    refresh = issue_refresh_token()
    r_hash = sha256_hex(refresh)
    sess_id = str(uuid.uuid4())

    await db.execute(
        text("""
            INSERT INTO license_sessions
              (id, license_id, device_id, refresh_token_hash, issued_at, expires_at, revoked)
            VALUES
              (:id, :lid, :did, :h, NOW(), NOW() + (:days * INTERVAL '1 day'), FALSE)
        """),
        {"id": sess_id, "lid": license_id, "did": deviceId, "h": r_hash, "days": REFRESH_DAYS},
    )
    await db.commit()
    return refresh

async def validate_refresh(db: AsyncSession, refreshToken: str, deviceId: str) -> str:
    r_hash = sha256_hex(refreshToken)

    res = await db.execute(
        text("""
            SELECT l.license_key, ls.device_id, ls.expires_at, ls.revoked
            FROM license_sessions ls
            JOIN licenses l ON l.id = ls.license_id
            WHERE ls.refresh_token_hash = :h
            LIMIT 1
        """),
        {"h": r_hash},
    )
    rec = res.mappings().first()

    if not rec:
        raise HTTPException(status_code=401, detail="Refresh token inválido")

    if bool(rec["revoked"]) is True:
        raise HTTPException(status_code=401, detail="Refresh token revocado")

    exp_at = rec["expires_at"]  # ✅ SIEMPRE asignado aquí

    if exp_at is None:
        raise HTTPException(status_code=401, detail="Refresh token expirado")

    if exp_at.tzinfo is None:
        exp_at = exp_at.replace(tzinfo=timezone.utc)

    if datetime.now(timezone.utc) >= exp_at:
        raise HTTPException(status_code=401, detail="Refresh token expirado")

    if rec["device_id"] != deviceId:
        raise HTTPException(status_code=401, detail="Refresh token no pertenece a este dispositivo")

    return rec["license_key"]

# =========================
# ENDPOINTS
# =========================
@app.post("/activate", response_model=ActivateResponse)
async def activate(req: ActivateRequest, request: Request, db: AsyncSession = Depends(get_db)):
    _rate_limit(request, limiter_sensitive)
    logger.info("activate request")
    license_id = await ensure_license_ok(db, req.licenseKey, req.deviceId)
    access = issue_access_token(req.licenseKey, req.deviceId)
    refresh = await create_refresh_session(db, license_id, req.deviceId)
    logger.info("activate issued tokens")
    token = jwt.encode(
        {
            "exp": datetime.now(timezone.utc) + timedelta(days=5)
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )
    return {"accessToken": access, "refreshToken": refresh, "token": token}

@app.post("/refresh", response_model=RefreshResponse)
async def refresh(req: RefreshRequest, request: Request, db: AsyncSession = Depends(get_db)):
    _rate_limit(request, limiter_sensitive)
    try:
        license_key = await validate_refresh(db, req.refreshToken, req.deviceId)
        await ensure_license_ok(db, license_key, req.deviceId)
        new_access = issue_access_token(license_key, req.deviceId)
        return {"accessToken": new_access, "refreshToken": req.refreshToken}
    except DBAPIError:
        # si quieres ver el error real en consola, puedes loguearlo antes de responder
        raise HTTPException(status_code=503, detail="DB no disponible, intenta de nuevo")

@app.post("/validate")
async def validate(
    req: ValidateRequest,
    authorization: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
):
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Falta Bearer token")

    token = authorization.split(" ", 1)[1].strip()

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Access token expirado")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Access token inválido")

    if payload.get("deviceId") != req.deviceId:
        raise HTTPException(status_code=401, detail="Token no pertenece a este dispositivo")

    lic_key = payload.get("licenseKey")
    if not lic_key:
        raise HTTPException(status_code=401, detail="Token inválido")

    await ensure_license_ok(db, lic_key, req.deviceId)

    return {"ok": True}

def _ecf_obtener_clave_maestra():

    valor = os.getenv("ECF_CERT_MASTER_KEY", "").strip()

    if not valor:
        raise RuntimeError(
            "ECF_CERT_MASTER_KEY no está configurada"
        )

    try:
        clave = base64.b64decode(
            valor,
            validate=True
        )

    except Exception:
        raise RuntimeError(
            "ECF_CERT_MASTER_KEY no contiene Base64 válido"
        )

    if len(clave) != 32:
        raise RuntimeError(
            "ECF_CERT_MASTER_KEY debe contener exactamente 32 bytes"
        )

    return clave


def _ecf_cifrar_certificado(
    certificado_bytes: bytes,
    cert_password: str,
    empresa_uuid: str,
    certificado_id: str
):
    clave_maestra = _ecf_obtener_clave_maestra()
    clave_datos = secrets.token_bytes(32)

    aad = (
        f"factuplus:ecf-cert:v1:"
        f"{empresa_uuid}:{certificado_id}"
    ).encode("utf-8")

    paquete = json.dumps(
        {
            "pkcs12_b64": base64.b64encode(
                certificado_bytes
            ).decode("ascii"),
            "password": cert_password
        },
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")

    payload_nonce = secrets.token_bytes(12)

    payload_cifrado = AESGCM(clave_datos).encrypt(
        payload_nonce,
        paquete,
        aad
    )

    clave_nonce = secrets.token_bytes(12)

    clave_cifrada = AESGCM(clave_maestra).encrypt(
        clave_nonce,
        clave_datos,
        aad
    )

    return {
        "payload_cifrado": payload_cifrado,
        "clave_cifrada": clave_cifrada,
        "nonce": payload_nonce + clave_nonce,
        "proveedor_claves": "local-env-envelope-v1",
        "referencia_clave": "env:ECF_CERT_MASTER_KEY",
        "version_cifrado": 1
    }

def _ecf_descifrar_certificado(registro):
    if registro.proveedor_claves != "local-env-envelope-v1":
        raise RuntimeError("Proveedor de claves no soportado")

    if registro.version_cifrado != 1:
        raise RuntimeError("Versión de cifrado no soportada")

    nonce = bytes(registro.nonce or b"")

    if len(nonce) != 24:
        raise RuntimeError("El nonce almacenado no tiene una longitud válida")

    payload_nonce = nonce[:12]
    clave_nonce = nonce[12:24]

    clave_maestra = _ecf_obtener_clave_maestra()

    aad = (
        f"factuplus:ecf-cert:v1:"
        f"{registro.empresa_uuid}:{registro.id}"
    ).encode("utf-8")

    clave_datos = AESGCM(clave_maestra).decrypt(
        clave_nonce,
        bytes(registro.clave_cifrada),
        aad
    )

    paquete_cifrado = AESGCM(clave_datos).decrypt(
        payload_nonce,
        bytes(registro.payload_cifrado),
        aad
    )

    paquete = json.loads(
        paquete_cifrado.decode("utf-8")
    )

    certificado_bytes = base64.b64decode(
        paquete["pkcs12_b64"],
        validate=True
    )

    cert_password = paquete["password"]

    if not certificado_bytes or not cert_password:
        raise RuntimeError("El contenido del certificado está incompleto")

    return certificado_bytes, cert_password    
# Get planes
@app.get("/plans/{plan_key}")
async def get_plan(
    plan_key: str,
    env: PaypalEnv = Query(PaypalEnv.sandbox, description="sandbox o live"),
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(Planes)
        .where(
            Planes.plan_key == plan_key,
            Planes.env == env,
            Planes.is_active == True,
        )
        .limit(1)
    )
    

    result = await db.execute(stmt)
    plan = result.scalars().first()

    if not plan:
        raise HTTPException(status_code=404, detail="Plan no encontrado o inactivo")

    return {
        "plan_key": plan.plan_key,
        "env": plan.env.value if hasattr(plan.env, "value") else str(plan.env),
        "paypal_plan_id": plan.paypal_plan_id,
        "price": str(plan.price),      # Numeric -> string
        "currency": plan.currency,
        "name": plan.name,
        "id": plan.id,
    }
    
    # 
    
# --------- PAYPAL TOKEN ----------
async def get_access_token() -> str:
    if not PAYPAL_CLIENT_ID or not PAYPAL_CLIENT_SECRET:
        raise HTTPException(status_code=500, detail="Faltan credenciales PayPal")

    auth = base64.b64encode(
        f"{PAYPAL_CLIENT_ID}:{PAYPAL_CLIENT_SECRET}".encode()
    ).decode()

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(
            f"{PAYPAL_BASE_URL}/v1/oauth2/token",
            headers={
                "Authorization": f"Basic {auth}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            data="grant_type=client_credentials",
        )

    if r.status_code >= 400:
        raise HTTPException(status_code=400, detail=r.text)

    return r.json()["access_token"]

class CreateSubscriptionBody(BaseModel):
    plan_id: str
    user_id: str
    correo_user: str
    env: PaypalEnv = PaypalEnv.sandbox
    
from sqlalchemy import select, desc
from models import PaypalSubscription

@app.post("/paypal/create-subscription")
async def create_subscription(
    body: CreateSubscriptionBody,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    _rate_limit(request, limiter_sensitive)
    token = await get_access_token()

    payload = {
        "plan_id": body.plan_id,
        "custom_id": body.user_id,
        "application_context": {
            "brand_name": "LUNA",
            "user_action": "SUBSCRIBE_NOW",
            "return_url": PAYPAL_RETURN_URL,
            "cancel_url": PAYPAL_CANCEL_URL,
        },
    }
    
    logger.info("create-subscription for user_id=%s", body.user_id)

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(
            f"{PAYPAL_BASE_URL}/v1/billing/subscriptions",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json=payload,
        )
        
        

    if r.status_code >= 400:
        raise HTTPException(status_code=400, detail=r.json())

    data = r.json()
    approve_url = next((l["href"] for l in data.get("links", []) if l.get("rel") == "approve"), None)

    paypal_subscription_id = data.get("id")
    paypal_status = data.get("status") or "CREATED"

    env_value = body.env.value if hasattr(body.env, "value") else str(body.env)

    # ✅ Busca el registro mas reciente para (user_id, env, plan_id)
    q = await db.execute(
        select(PaypalSubscription)
        .where(
            PaypalSubscription.user_id == body.user_id,
            PaypalSubscription.env == env_value,
            PaypalSubscription.paypal_plan_id == body.plan_id,
        )
        .order_by(desc(PaypalSubscription.created_at))
        .limit(1)
    )
    row = q.scalar_one_or_none()

    if row:
        # ✅ Actualiza el existente
        row.paypal_subscription_id = paypal_subscription_id
        row.status = paypal_status
        row.approve_url = approve_url
        row.raw = data
    else:
        # ✅ Inserta uno nuevo
        row = PaypalSubscription(
            env=env_value,
            user_id=body.user_id,
            paypal_plan_id=body.plan_id,
            paypal_subscription_id=paypal_subscription_id,
            status=paypal_status,
            approve_url=approve_url,
            subscriber_email=body.correo_user,
            raw=data,
        )
        db.add(row)

    await db.commit()

    return {
        "subscription_id": paypal_subscription_id,
        "status": paypal_status,
        "approve_url": approve_url,
    }

@app.get("/paypal/subscription-status")
async def paypal_subscription_status(subscription_id: str):
    token = await get_access_token()

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(
            f"{PAYPAL_BASE_URL}/v1/billing/subscriptions/{subscription_id}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
        )

    if r.status_code >= 400:
        raise HTTPException(status_code=400, detail=r.json())

    data = r.json()
    return {
        "id": data.get("id"),
        "status": data.get("status"),  # ACTIVE / APPROVAL_PENDING / CANCELLED...
    }

def generate_license_key(prefix: str = "LUNA") -> str:
    chars = string.ascii_uppercase + string.digits  # A-Z 0-9
    
    def block(n=4):
        return "".join(secrets.choice(chars) for _ in range(n))
    
    return f"{prefix}-{block()}-{block()}-{block()}"
""" @app.get("/paypal/return")
async def paypal_return(subscription_id: str, db: AsyncSession = Depends(get_db)):
    token = await get_access_token()

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(
            f"{PAYPAL_BASE_URL}/v1/billing/subscriptions/{subscription_id}",
            headers={"Authorization": f"Bearer {token}"}
        )

    if r.status_code >= 400:
        raise HTTPException(status_code=400, detail=r.json())

    data = r.json()
    status = data.get("status")  # ACTIVE, APPROVAL_PENDING, CANCELLED, etc.
    user_id = data.get("custom_id")  # el que mandaste en create-subscription como custom_id

    # 1) Buscar suscripción
    q = await db.execute(
        select(PaypalSubscription)
        .where(PaypalSubscription.paypal_subscription_id == subscription_id)
        .order_by(desc(PaypalSubscription.created_at))
        .limit(1)
    )
    row = q.scalar_one_or_none()

    # 2) Crear o actualizar
    if not row:
        row = PaypalSubscription(
            env=data.get("environment") or "sandbox",
            user_id=user_id,
            paypal_plan_id=data.get("plan_id"),
            paypal_subscription_id=subscription_id,
            status=status,
            approve_url=None,
            raw=data,
            # license_id=None  # si existe el campo
        )
        db.add(row)
    else:
        row.status = status
        row.raw = data

    # 3) ✅ Si ya está ACTIVE, crear licencia (una sola vez)
    created_license = None
    if status == "ACTIVE":
        # Idempotencia: si ya tiene licencia asociada, no crear otra
        if getattr(row, "license_id", None) is None:
            # generar key y asegurar unicidad
            # (por si colisiona con UNIQUE, reintenta)
            for _ in range(5):
                key = generate_license_key()
                lic = License(
                    user_id=row.user_id,
                    license_key=key,
                    status="active",
                    max_devices=1,
                    notes=f"Created from PayPal subscription {subscription_id}",
                )
                db.add(lic)
                try:
                    await db.flush()  # obtiene lic.id y valida UNIQUE(license_key) sin commit aún
                    created_license = lic
                    break
                except Exception:
                    # posible colisión unique (muy raro) u otro error => reintenta
                    await db.rollback()
                    # reatacha row porque rollback la saca del estado pending en algunos casos
                    # (alternativa: manejar IntegrityError específicamente)
                    q2 = await db.execute(
                        select(PaypalSubscription)
                        .where(PaypalSubscription.paypal_subscription_id == subscription_id)
                        .order_by(desc(PaypalSubscription.created_at))
                        .limit(1)
                    )
                    row = q2.scalar_one()

            if created_license:
                row.license_id = created_license.id  # requiere columna license_id

    await db.commit()

    return {
        "ok": True,
        "subscription_id": subscription_id,
        "status": status,
        "license": {
            "id": str(created_license.id),
            "license_key": created_license.license_key,
        } if created_license else None
    }
     """
     
@app.get("/paypal/return")
def paypal_return():
    return {"ok": True, "status": "ACTIVE"}

from sqlalchemy import select, desc
from fastapi import Depends, HTTPException

@app.get("/paypal/restore")
async def restore(user_id: str, db: AsyncSession = Depends(get_db)):
    q = await db.execute(
        select(PaypalSubscription)
        .where(
            PaypalSubscription.user_id == user_id,
            PaypalSubscription.status == "ACTIVE"
        )
        .order_by(desc(PaypalSubscription.created_at))
        .limit(1)
    )
    sub = q.scalar_one_or_none()
    if not sub:
        return {"ok": False, "msg": "No hay suscripción activa"}

    # ✅ Buscar licencia por subscription_id (guardado en licenses.user_id)
    q2 = await db.execute(
        select(License)
        .where(License.user_id == sub.paypal_subscription_id)
        .order_by(desc(License.created_at))
        .limit(1)
    )
    lic = q2.scalar_one_or_none()

    return {
        "ok": True,
        "subscription_id": sub.paypal_subscription_id,
        "status": sub.status,
        "license_key": lic.license_key if lic else None,
    }



""" @app.get("/paypal/return")
def paypal_return(subscription_id: str | None = None):
    return RedirectResponse(
        url=f"luna://paypal/success?sub={subscription_id or ''}"
    ) """

@app.get("/paypal/cancel")
def paypal_cancel():
    return {"ok": True, "status": "CANCELLED"}

async def verify_paypal_webhook(request: Request, body: dict, token: str):
    # ✅ DEV BYPASS: permite Invoke-RestMethod sin headers
    if not VERIFY_PAYPAL_WEBHOOKS:
        return True

    # Headers que PayPal SIEMPRE manda para verificar
    transmission_id = request.headers.get("paypal-transmission-id")
    transmission_time = request.headers.get("paypal-transmission-time")
    cert_url = request.headers.get("paypal-cert-url")
    auth_algo = request.headers.get("paypal-auth-algo")
    transmission_sig = request.headers.get("paypal-transmission-sig")

    if not PAYPAL_WEBHOOK_ID:
        raise HTTPException(status_code=500, detail="PAYPAL_WEBHOOK_ID is not set")

    if not all([transmission_id, transmission_time, cert_url, auth_algo, transmission_sig]):
        raise HTTPException(
            status_code=400,
            detail="Missing PayPal verification headers",
        )

    payload = {
        "auth_algo": auth_algo,
        "cert_url": cert_url,
        "transmission_id": transmission_id,
        "transmission_sig": transmission_sig,
        "transmission_time": transmission_time,
        "webhook_id": PAYPAL_WEBHOOK_ID,
        "webhook_event": body,
    }

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(
            f"{PAYPAL_BASE_URL}/v1/notifications/verify-webhook-signature",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json=payload,
        )

    if r.status_code >= 400:
        raise HTTPException(status_code=400, detail={"verify_error": r.json()})

    verification_status = r.json().get("verification_status")
    if verification_status != "SUCCESS":
        raise HTTPException(status_code=400, detail={"verification_status": verification_status})

    return True

def _extract_subscription_id(event_type: str | None, body: dict) -> str | None:
    resource = body.get("resource") or {}

    subscription_id = None

    # Eventos de suscripción "nativos" (BILLING.SUBSCRIPTION.*)
    if body.get("resource_type") == "subscription" or (event_type or "").startswith("BILLING.SUBSCRIPTION."):
        subscription_id = resource.get("id")

    # Eventos de pago/sale/capture
    if not subscription_id:
        subscription_id = resource.get("billing_agreement_id")

    return subscription_id


def _extract_resource_id(body: dict) -> str | None:
    resource = body.get("resource") or {}
    return (
        resource.get("id")
        or resource.get("billing_agreement_id")
        or resource.get("custom_id")
        or None
    )


async def _register_paypal_event(db: AsyncSession, *, env: PaypalEnv, body: dict) -> tuple[bool, int | None]:
    """
    Inserta el evento en paypal_webhook_events (idempotente).
    Retorna: (is_duplicate, event_row_id)
    """
    paypal_event_id = body.get("id")  # PayPal EVENT id (normalmente viene como "id")
    event_type = body.get("event_type") or "UNKNOWN"

    if not paypal_event_id:
        raise HTTPException(status_code=400, detail="Webhook PayPal sin body.id (paypal_event_id)")

    resource_id = _extract_resource_id(body)

    stmt = (
        insert(PaypalWebhookEvent)
        .values(
            env=env,
            paypal_event_id=paypal_event_id,
            event_type=event_type,
            resource_id=resource_id,
            payload=body,
            processing_status="received",
        )
        .on_conflict_do_nothing(index_elements=["env", "paypal_event_id"])
        .returning(PaypalWebhookEvent.id)
    )

    res = await db.execute(stmt)
    new_id = res.scalar_one_or_none()
    return (new_id is None), new_id


async def _mark_paypal_event(db: AsyncSession, *, event_row_id: int, status: str):
    await db.execute(
        update(PaypalWebhookEvent)
        .where(PaypalWebhookEvent.id == event_row_id)
        .values(
            processing_status=status,   # processed|failed
            processed_at=datetime.now(timezone.utc),
        )
    )


@app.post("/paypal/webhook")
async def paypal_webhook(request: Request, db: AsyncSession = Depends(get_db)):
    _rate_limit(request, limiter_webhook)
    body = await request.json()

    # ✅ ENV (ajústalo a tu config real)
    # Si guardas env="sandbox" en PaypalSubscription, usa sandbox aquí.
    env = PaypalEnv.sandbox  # en producción: PaypalEnv.live

    # ✅ 0) REGISTRAR EVENTO (SIEMPRE PRIMERO) + idempotencia
    try:
        is_dup, event_row_id = await _register_paypal_event(db, env=env, body=body)
        await db.commit()  # commit SOLO del log
    except Exception as e:
        await db.rollback()
        # Para no provocar reintentos infinitos de PayPal, responde 200
        return {"ok": True, "msg": f"No se pudo registrar el evento: {str(e)}"}

    # Si es duplicado, no reproceses
    if is_dup:
        return {"ok": True, "duplicate": True}

    try:
        # 1) Verificar firma (solo si está activado)
        if VERIFY_PAYPAL_WEBHOOKS:
            token = await get_access_token()
            await verify_paypal_webhook(request, body, token)
        # else: DEV ONLY

        # 2) Procesar evento
        event_type = body.get("event_type")
        resource = body.get("resource", {}) or {}

        # ✅ subscription_id robusto
        subscription_id = _extract_subscription_id(event_type, body)

        # status
        status = resource.get("status")

        # user_id (custom_id) puede venir o no según evento
        user_id = resource.get("custom_id")

        # 3) DB update
        if not subscription_id:
            # No puedo asociar nada, pero el evento ya quedó logueado
            await _mark_paypal_event(db, event_row_id=event_row_id, status="processed")
            await db.commit()
            return {"ok": True, "msg": "No subscription_id found in webhook"}

        q = await db.execute(
            select(PaypalSubscription)
            .where(PaypalSubscription.paypal_subscription_id == subscription_id)
            .order_by(desc(PaypalSubscription.created_at))
            .limit(1)
        )
        row = q.scalar_one_or_none()

        if not row:
            # crear
            row = PaypalSubscription(
                env="sandbox",
                user_id=user_id or "UNKNOWN",
                paypal_plan_id=resource.get("plan_id"),
                paypal_subscription_id=subscription_id,
                status=status or "UNKNOWN",
                approve_url=None,
                raw=body,
            )
            db.add(row)
            await db.flush()  # asegura row.id si lo necesitas
        else:
            row.status = status or row.status
            row.raw = body

        # ✅ ACTIVAR (cuando se activa la suscripción)
        is_active = (event_type == "BILLING.SUBSCRIPTION.ACTIVATED" or status == "ACTIVE")

        if is_active and getattr(row, "license_id", None) is None:
            key = None
            lic = None

            for _ in range(5):
                key = generate_license_key()

                # ⚠️ Si tu diseño REAL es que License.user_id sea el machine_id:
                # usa: user_id=(row.user_id or user_id or "UNKNOWN")
                # Si tu diseño es usar subscription_id como "user_id" de licencia, deja esto:
                lic = License(
                    user_id=subscription_id,
                    license_key=key,
                    status="active",
                    max_devices=2,
                    notes=f"Created from PayPal webhook {subscription_id}",
                )
                db.add(lic)

                try:
                    await db.flush()
                    row.license_id = lic.id
                    break
                except Exception:
                    await db.rollback()

                    # Re-obtener la suscripción para evitar estado inválido
                    q2 = await db.execute(
                        select(PaypalSubscription)
                        .where(PaypalSubscription.paypal_subscription_id == subscription_id)
                        .order_by(desc(PaypalSubscription.created_at))
                        .limit(1)
                    )
                    row = q2.scalar_one()

            # Enviar correo si hay email guardado y key creada
            if row and getattr(row, "subscriber_email", None) and key:
                enviar_correo(
                    row.subscriber_email,
                    key,
                    max_devices="2",
                    plan="LUNA PREMIUM",
                    renovacion="21/2/2026",
                    subscription_id=subscription_id,
                )
            else:
                print("Esta suscripción no tiene correo guardado aún")

        # ✅ Pagos mensuales: sale/capture completed
        is_payment_ok = event_type in ("PAYMENT.SALE.COMPLETED", "PAYMENT.CAPTURE.COMPLETED")

        if is_payment_ok:
            qlic = await db.execute(
                select(License)
                .where(License.user_id == subscription_id)
                .limit(1)
            )
            lic = qlic.scalar_one_or_none()

            if not lic:
                for _ in range(5):
                    key = generate_license_key()
                    lic = License(
                        user_id=subscription_id,
                        license_key=key,
                        status="active",
                        max_devices=2,
                        notes=f"Activated by payment webhook {subscription_id}",
                    )
                    db.add(lic)
                    try:
                        await db.flush()
                        break
                    except Exception:
                        await db.rollback()
            else:
                if lic.status != "active":
                    lic.status = "active"
                    lic.paypal_status = "ACTIVE"
                    lic.cancel_requested = False

        # ✅ REVOCAR
        lic = None

        if event_type in (
            "BILLING.SUBSCRIPTION.CANCELLED",
            "BILLING.SUBSCRIPTION.SUSPENDED",
            "BILLING.SUBSCRIPTION.EXPIRED",
        ):
            # buscar licencia (si existe)
            qlic = await db.execute(
                select(License)
                .where(License.user_id == subscription_id)
                .order_by(desc(License.created_at))
                .limit(1)
            )
            lic = qlic.scalar_one_or_none()

            # ✅ SIEMPRE marcar intención de cancelación
            if lic:
                lic.cancel_requested = True

            # ✅ Si es CANCELLED: NO tocar status local ni revocar (PayPal puede seguir ACTIVE hasta fin de periodo)
            if event_type == "BILLING.SUBSCRIPTION.CANCELLED":
                pass

            else:
                # SUSPENDED / EXPIRED sí deben reflejarse localmente
                map_status = {
                    "BILLING.SUBSCRIPTION.SUSPENDED": "SUSPENDED",
                    "BILLING.SUBSCRIPTION.EXPIRED": "EXPIRED",
                }
                row.status = map_status.get(event_type, row.status)

                if lic:
                    lic.status = "revoked"
                    lic.paypal_status = row.status
        # ✅ Marcar evento como processed + commit final
        await _mark_paypal_event(db, event_row_id=event_row_id, status="processed")
        await db.commit()
        return {"ok": True}

    except Exception as e:
        await db.rollback()

        # ✅ Marcar evento como failed (commit separado)
        try:
            await _mark_paypal_event(db, event_row_id=event_row_id, status="failed")
            await db.commit()
        except Exception:
            await db.rollback()

        # Responder 200 para que PayPal no reintente infinito.
        return {"ok": True, "msg": "Evento registrado pero falló el procesamiento", "error": str(e)}



# 
class CreateProductBody(BaseModel):
    name: str = "LUNA Premium"
    description: str = "Suscripción mensual a LUNA"
    

@app.post("/paypal/create-product")
async def create_product(
    body: CreateProductBody,
    _=Depends(require_internal_key),
):
    token = await get_access_token()

    payload = {
        "name": body.name,
        "type": "SERVICE",
        "category": "SOFTWARE",
        "description": body.description,
    }

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(
            f"{PAYPAL_BASE_URL}/v1/catalogs/products",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json=payload,
        )

    if r.status_code >= 400:
        try:
            detail = r.json()
        except Exception:
            detail = {"raw": r.text}
        raise HTTPException(status_code=r.status_code, detail=detail)

    return r.json()

class CreatePlanBody(BaseModel):
    product_id: str
    price: str = "9.99"
    currency: str = "USD"

@app.post("/paypal/create-plan")
async def create_plan(
    body: CreatePlanBody,
    _=Depends(require_internal_key),
):
    token = await get_access_token()

    payload = {
        "product_id": body.product_id,
        "name": "LUNA Mensual",
        "billing_cycles": [
            {
                "frequency": {"interval_unit": "MONTH", "interval_count": 1},
                "tenure_type": "REGULAR",
                "sequence": 1,
                "total_cycles": 0,  # 0 = ilimitado
                "pricing_scheme": {
                    "fixed_price": {"value": str(body.price), "currency_code": body.currency}
                },
            }
        ],
        "payment_preferences": {
            "auto_bill_outstanding": True,
            "setup_fee_failure_action": "CANCEL",
            "payment_failure_threshold": 3,
        },
    }

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.post(
            f"{PAYPAL_BASE_URL}/v1/billing/plans",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json=payload,
        )

    if r.status_code >= 400:
        # Manejo robusto del error
        try:
            detail = r.json()
        except Exception:
            detail = {"raw": r.text}
        raise HTTPException(status_code=r.status_code, detail=detail)

    return r.json()
# Extraer datos licencias desde paypal

@app.get("/license/extract")
async def extract_license_info(
    _=Depends(require_internal_key),

    license_key: str = Query(..., min_length=5),
    db: AsyncSession = Depends(get_db),
):
    # 1) Buscar licencia por key
    q = await db.execute(select(License).where(License.license_key == license_key))
    lic = q.scalar_one_or_none()
    if not lic:
        raise HTTPException(status_code=404, detail="Licencia no encontrada")

    # 2) Tomar subscription_id desde la BD (licenses.user_id)
    subscription_id = (lic.user_id or "").strip()
    if not subscription_id:
        raise HTTPException(
            status_code=400,
            detail="Esta licencia no tiene subscription_id en licenses.user_id",
        )

    # 3) Consultar PayPal
    token = await get_access_token()
    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(
            f"{PAYPAL_BASE_URL}/v1/billing/subscriptions/{subscription_id}",
            headers={"Authorization": f"Bearer {token}"},
        )

    if r.status_code >= 400:
        raise HTTPException(status_code=502, detail={"paypal_error": r.json()})

    data = r.json()

    # 4) Extraer info útil
    paypal_status = data.get("status")  # ACTIVE, CANCELLED, SUSPENDED, etc.

    billing_info = data.get("billing_info") or {}
    last_payment = billing_info.get("last_payment") or {}
    last_payment_time = last_payment.get("time")
    last_payment_amount = (last_payment.get("amount") or {}).get("value")
    last_payment_currency = (last_payment.get("amount") or {}).get("currency_code")
    next_billing_time = billing_info.get("next_billing_time")

    # 5) Sincronizar estado local
    if paypal_status != "ACTIVE":
        lic.status = "revoked"
    else:
        lic.status = "active"

    await db.commit()

    return {
        "ok": True,
        "license": {
            "license_key": lic.license_key,
            "status_local": lic.status,
            "subscription_id": subscription_id,
        },
        "paypal": {
            "status": paypal_status,
            "last_payment_time": last_payment_time,
            "last_payment_amount": last_payment_amount,
            "last_payment_currency": last_payment_currency,
            "next_billing_time": next_billing_time,
        },
    }
 
VERIFY_TTL_HOURS = 6
PAYPAL_FAIL_GRACE_HOURS = 24
CANCEL_REFRESH_GRACE_MINUTES = 5


def utcnow() -> datetime:
    return datetime.now(timezone.utc)

def safe_upper(v: str | None) -> str:
    return (v or "").strip().upper()

def parse_iso(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

def is_dt(v) -> bool:
    return isinstance(v, datetime)

def iso_or_none(v) -> str | None:
    return v.isoformat() if is_dt(v) else None

def get_attr(obj, name: str, default=None):
    return getattr(obj, name, default)

def set_attr_if_exists(obj, name: str, value):
    if hasattr(obj, name):
        setattr(obj, name, value)

def is_stale(last_sync_at: datetime | None, ttl_hours: float) -> bool:
    if not is_dt(last_sync_at):
        return True
    return (utcnow() - last_sync_at).total_seconds() > ttl_hours * 3600

def can_trust_cache(last_sync_at: datetime | None, grace_hours: float) -> bool:
    if not is_dt(last_sync_at):
        return False
    return (utcnow() - last_sync_at).total_seconds() <= grace_hours * 3600

def compute_paid_through_monthly(last_payment_time: datetime | None) -> datetime | None:
    if not is_dt(last_payment_time):
        return None
    return last_payment_time + relativedelta(months=1)

def compute_premium_window(
    paypal_status: str,
    last_payment_time: datetime | None,
    next_billing_time: datetime | None,
) -> tuple[bool, datetime | None]:
    """
    premium = now < paid_through
    paid_through = next_billing_time OR last_payment_time + 1 mes
    """
    now = utcnow()
    status = safe_upper(paypal_status)

    paid_through = next_billing_time if is_dt(next_billing_time) else None
    if not paid_through:
        paid_through = compute_paid_through_monthly(last_payment_time)

    if not paid_through:
        return False, None

    if status == "EXPIRED":
        return False, paid_through

    return now < paid_through, paid_through

CANCEL_REFRESH_WINDOW_HOURS = 24
CANCEL_TTL_MINUTES = 15

def refresh_due_to_cancel_requested(lic) -> bool:
    if not bool(get_attr(lic, "cancel_requested", False)):
        return False
    at = get_attr(lic, "cancel_requested_at", None)
    if not at:
        return True  # no sabemos cuándo, refresca siempre
    return utcnow() - at < timedelta(hours=CANCEL_REFRESH_WINDOW_HOURS)

def compute_paid_through_local(lic) -> datetime | None:
    """
    Calcula paid_through aunque no tengas columna:
    - si existe lic.paid_through úsalo
    - si no, usa last_payment_time + 1 mes
    """
    pt = get_attr(lic, "paid_through", None)
    if is_dt(pt):
        return pt

    lpt = get_attr(lic, "last_payment_time", None)
    if is_dt(lpt):
        return compute_paid_through_monthly(lpt)

    return None

def build_response(
    lic,
    subscription_id: str,
    premium: bool,
    source: str,
    paypal_status_real: str | None = None,   # lo que PayPal dijo ahora/último refresh
    paid_through: datetime | None = None,
    warning: str | None = None,
):
    # cached status (lo que tengas guardado)
    paypal_status_cached = get_attr(lic, "paypal_status", None)

    # asegura paid_through aunque sea cache
    paid_through_final = paid_through if is_dt(paid_through) else compute_paid_through_local(lic)

    return {
        "ok": True,
        "premium": premium,
        "source": source,
        **({"warning": warning} if warning else {}),
        "license": {
            "license_key": lic.license_key,
            "status_local": get_attr(lic, "status", None),
            "subscription_id": subscription_id,
            "last_sync_at": iso_or_none(get_attr(lic, "last_sync_at", None)),
            "cancel_requested": bool(get_attr(lic, "cancel_requested", False)),
            "paid_through": iso_or_none(paid_through_final),
            
            "limits": {
                "max_devices": get_attr(lic, "max_devices", 1),
                "max_cajas": get_attr(lic, "max_cajas", None),
                "max_usuarios": get_attr(lic, "max_usuarios", None),
                "max_roles": get_attr(lic, "max_roles", None)
            }
        },
        "paypal": {
            # ✅ NO confundir más:
            "status_real": paypal_status_real,     # puede ser None en CACHE
            "status_cached": paypal_status_cached, # lo que está en DB
            # si quieres un solo "status" para el frontend:
            # - en refresh: usa real
            # - en cache: usa cached
            "status": paypal_status_real if paypal_status_real is not None else paypal_status_cached,

            "last_payment_time": iso_or_none(get_attr(lic, "last_payment_time", None)),
            "last_payment_amount": str(get_attr(lic, "last_payment_amount", None))
                if get_attr(lic, "last_payment_amount", None) is not None else None,
            "last_payment_currency": get_attr(lic, "last_payment_currency", None),
            "next_billing_time": iso_or_none(get_attr(lic, "next_billing_time", None)),
        },
    }


def compute_premium_from_local(lic) -> bool:
    """
    Decide si la licencia es premium SOLO con datos locales.
    No llama a PayPal.
    """
    # Si tienes status local
    status = getattr(lic, "status", None)
    if status == "active":
        return True

    # Fallback por fecha (si existe paid_through)
    paid_through = getattr(lic, "paid_through", None)
    if isinstance(paid_through, datetime):
        return utcnow() < paid_through

    # Último fallback: no premium
    return False


async def refresh_from_paypal(subscription_id: str) -> dict:
    """
    Devuelve el JSON de PayPal para una suscripción.
    """
    token = await get_access_token()

    async with httpx.AsyncClient() as client:
        r = await client.get(
            f"{PAYPAL_BASE_URL}/v1/billing/subscriptions/{subscription_id}",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        r.raise_for_status()
        return r.json()
    
def mark_suspicious(lic, reason: str):
    """
    Marca la licencia como sospechosa y corta el premium.
    """
    if hasattr(lic, "suspicious"):
        lic.suspicious = True

    if hasattr(lic, "suspicious_reason"):
        lic.suspicious_reason = reason[:255]

    if hasattr(lic, "suspicious_at"):
        lic.suspicious_at = utcnow()

    # 🔒 Corte inmediato local
    if hasattr(lic, "status"):
        lic.status = "revoked"
    
@app.get("/license/verify")
async def verify_license(
    _=Depends(require_internal_key),
    license_key: str = Query(..., min_length=5),
    force_refresh: bool = Query(False),
    db: AsyncSession = Depends(get_db),
):
    # 1) Buscar licencia
    q = await db.execute(select(License).where(License.license_key == license_key))
    lic = q.scalar_one_or_none()
    if not lic:
        raise HTTPException(status_code=404, detail="Licencia no encontrada")
    
    if bool(get_attr(lic, "suspicious", False)):
        return build_response(
            lic=lic,
            subscription_id=get_attr(lic, "user_id", None),
            premium=False,
            source="SECURITY_BLOCK",
            paypal_status_real=None,
            paid_through=get_attr(lic, "paid_through", None),
            warning="LICENSE_MARKED_SUSPICIOUS",
        )

    # 2) subscription_id (nuevo campo primero, fallback al user_id antiguo)
    subscription_id = (
        (get_attr(lic, "paypal_subscription_id", None) or get_attr(lic, "user_id", None) or "")
        .strip()
    )

    if not subscription_id:
        return {
            "ok": True,
            "premium": False,
            "reason": "NO_SUBSCRIPTION_ID",
            "source": "NO_SUBSCRIPTION_ID",
            "license": {
                "license_key": get_attr(lic, "license_key", None),
                "status_local": get_attr(lic, "status", None),
                "subscription_id": None,
                "last_sync_at": iso_or_none(get_attr(lic, "last_sync_at", None)),
                "cancel_requested": bool(get_attr(lic, "cancel_requested", False)),
                "paid_through": iso_or_none(get_attr(lic, "paid_through", None)),

                "limits": {
                    "max_devices": get_attr(lic, "max_devices", 1),
                    "max_cajas": get_attr(lic, "max_cajas", None),
                    "max_usuarios": get_attr(lic, "max_usuarios", None),
                    "max_roles": get_attr(lic, "max_roles", None)
                }
            },
            "paypal": None,
        }

    # 3) Decide si refrescar:
    #    - force_refresh=True => siempre PayPal
    #    - cancel_requested=True => PayPal cada 15 min
    #    - normal => PayPal por TTL VERIFY_TTL_HOURS
    last_sync_at = get_attr(lic, "last_sync_at", None)
    cancel_requested = bool(get_attr(lic, "cancel_requested", False))

    cancel_stale = is_stale(last_sync_at, CANCEL_TTL_MINUTES / 60)  # minutos -> horas
    normal_stale = is_stale(last_sync_at, VERIFY_TTL_HOURS)

    must_refresh = bool(force_refresh) or (cancel_requested and cancel_stale) or normal_stale

    # 4) CACHE si está fresco y no hay que refrescar
    if not must_refresh:
        premium_local = compute_premium_from_local(lic)
        return build_response(
            lic=lic,
            subscription_id=subscription_id,
            premium=premium_local,
            source="CACHE",
            paypal_status_real=None,  # cache: no consultamos PayPal
            paid_through=get_attr(lic, "paid_through", None),
        )

    # 5) PAYPAL REFRESH
    try:
        data = await refresh_from_paypal(subscription_id)
        paypal_status_real = safe_upper(data.get("status"))

        billing_info = data.get("billing_info") or {}
        last_payment = billing_info.get("last_payment") or {}

        last_payment_time = parse_iso(last_payment.get("time"))
        next_billing_time = parse_iso(billing_info.get("next_billing_time"))

        premium_final, paid_through = compute_premium_window(
            paypal_status=paypal_status_real,
            last_payment_time=last_payment_time,
            next_billing_time=next_billing_time,
        )
        
        if paid_through and paid_through > utcnow() + timedelta(days=45):
            mark_suspicious(
                lic,
                f"PAID_THROUGH_TOO_FAR paid_through={paid_through.isoformat()}"
            )
            premium_final = False

        # Guardar mínimos
        set_attr_if_exists(lic, "user_id", subscription_id)
        set_attr_if_exists(lic, "last_sync_at", utcnow())

        # Guardar billing SOLO si existen columnas
        set_attr_if_exists(lic, "last_payment_time", last_payment_time)
        set_attr_if_exists(lic, "last_payment_amount", (last_payment.get("amount") or {}).get("value"))
        set_attr_if_exists(lic, "last_payment_currency", (last_payment.get("amount") or {}).get("currency_code"))
        set_attr_if_exists(lic, "next_billing_time", next_billing_time)
        set_attr_if_exists(lic, "paid_through", paid_through)

        # ✅ CANCELLED pero aún pagado -> mantener premium, marcar cancel_requested, NO tocar paypal_status
        if paypal_status_real == "CANCELLED" and premium_final:
            set_attr_if_exists(lic, "cancel_requested", True)
            if hasattr(lic, "cancel_requested_at") and get_attr(lic, "cancel_requested_at", None) is None:
                set_attr_if_exists(lic, "cancel_requested_at", utcnow())
            # NO tocar paypal_status
        else:
            set_attr_if_exists(lic, "paypal_status", paypal_status_real)
            set_attr_if_exists(lic, "cancel_requested", paypal_status_real == "CANCELLED")
            if hasattr(lic, "cancel_requested_at"):
                set_attr_if_exists(
                    lic,
                    "cancel_requested_at",
                    utcnow() if paypal_status_real == "CANCELLED" else None
                )

        # estado local
        set_attr_if_exists(lic, "status", "active" if premium_final else "revoked")
        await db.execute(text("SET LOCAL app.verified_write = '1'"))
        await db.commit()
        await db.refresh(lic)

        return build_response(
            lic=lic,
            subscription_id=subscription_id,
            premium=premium_final,
            source="PAYPAL_REFRESH",
            paypal_status_real=paypal_status_real,
            paid_through=paid_through,
        )

    except Exception as e:
        if can_trust_cache(get_attr(lic, "last_sync_at", None), PAYPAL_FAIL_GRACE_HOURS):
            premium_local = compute_premium_from_local(lic)
            return build_response(
                lic=lic,
                subscription_id=subscription_id,
                premium=premium_local,
                source="CACHE_FALLBACK",
                paypal_status_real=None,
                paid_through=get_attr(lic, "paid_through", None),
                warning="PAYPAL_UNAVAILABLE_USING_CACHE",
            )

        raise HTTPException(
            status_code=503,
            detail={
                "msg": "PayPal no disponible y no hay cache confiable. Intenta de nuevo.",
                "error": str(e),
            },
        )

def enviar_correo(destinatario: str, key: str, max_devices: str, plan: str, renovacion: str, subscription_id: str):
    # Si quieres usar un link real, define esto arriba o pásalo como parámetro
    APP_OPEN_URL = "https://tu-dominio.com/abrir-luna"  # o luna://open si usas deep link

    HTML_CONTENT = f"""\
<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>Licencia LUNA</title>
</head>
<body style="margin:0;padding:0;background:#c7cfe9;font-family:Arial,Helvetica,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#c7cfe9;padding:20px 0;">
    <tr>
      <td align="center">
        <table width="600" cellpadding="0" cellspacing="0" style="background:#111a2e;border-radius:14px;border:1px solid #223053;">

          <tr>
            <td style="padding:24px;color:#ffffff;">
              <h1 style="margin:0;font-size:22px;letter-spacing:2px;">L U N A</h1>
              <p style="margin:4px 0 0;color:#a9b0c3;font-size:12px;">Licencia &amp; Suscripción</p>
            </td>
          </tr>

          <tr>
            <td style="padding:0 24px 24px;color:#ffffff;">
              <h2 style="font-size:20px;margin:0 0 8px;">¡Gracias por tu compra! 🎉</h2>
              <p style="color:#c7cce0;font-size:14px;line-height:1.6;">
                Tu licencia de <strong>LUNA</strong> ya está activa. Guarda este correo, contiene la información
                necesaria para usar tu app.
              </p>

              <div style="margin:20px 0;">
                <p style="margin:0 0 6px;color:#a9b0c3;font-size:12px;">Tu clave de licencia:</p>
                <div style="background:#0b1224;border:1px dashed #2a3a66;border-radius:10px;
                  padding:12px;font-family:Consolas,monospace;font-size:16px;">
                  {key}
                </div>
                <p style="margin:6px 0 0;color:#a9b0c3;font-size:12px;">
                  Máximo de dispositivos: <strong style="color:#fff;">{max_devices}</strong>
                </p>
              </div>

              <table width="100%" cellpadding="0" cellspacing="0" style="background:#0b1224;
                border:1px solid #223053;border-radius:10px;padding:12px;margin-top:10px;">
                <tr>
                  <td style="color:#a9b0c3;font-size:12px;">Plan</td>
                  <td align="right" style="color:#ffffff;font-size:12px;"><strong>{plan}</strong></td>
                </tr>
                <tr>
                  <td style="color:#a9b0c3;font-size:12px;">Estado</td>
                  <td align="right" style="color:#ffffff;font-size:12px;"><strong>ACTIVA</strong></td>
                </tr>
                <tr>
                  <td style="color:#a9b0c3;font-size:12px;">Próxima renovación</td>
                  <td align="right" style="color:#ffffff;font-size:12px;"><strong>{renovacion}</strong></td>
                </tr>
                <tr>
                  <td style="color:#a9b0c3;font-size:12px;">ID Suscripción</td>
                  <td align="right" style="color:#ffffff;font-size:12px;font-family:Consolas,monospace;">
                    {subscription_id}
                  </td>
                </tr>
              </table>

              <div style="margin-top:18px;color:#c7cce0;font-size:14px;line-height:1.6;">
                <strong style="color:#fff;">Cómo activar tu licencia:</strong>
                <ol style="margin:8px 0 0 18px;padding:0;">
                  <li>Abre la aplicación LUNA.</li>
                  <li>Pega tu clave.</li>
                  <li>Dale al botón de activar ahora.</li>
                </ol>
              </div>

              <div style="margin-top:18px;">
                <a href="{APP_OPEN_URL}" style="background:#6d5efc;color:#fff;
                  padding:12px 18px;border-radius:10px;font-size:14px;font-weight:bold;
                  text-decoration:none;display:inline-block;">
                  Abrir LUNA
                </a>
              </div>

              <p style="margin-top:16px;color:#a9b0c3;font-size:12px;line-height:1.6;">
                Si tienes algún problema, responde a este correo indicando tu <strong>License Key</strong>
                y tu <strong>ID de suscripción</strong>.
                No compartas tu clave públicamente.
              </p>

              <hr style="border:none;border-top:1px solid #223053;margin:18px 0;">

              <p style="color:#8f96ad;font-size:11px;">
                © 2026 LUNA. Todos los derechos reservados.
              </p>
            </td>
          </tr>

        </table>
      </td>
    </tr>
  </table>
</body>
</html>
"""

    # Validación antes de abrir SMTP (mejor)
    if not SMTP_USER or not SMTP_APP_PASSWORD:
        raise RuntimeError("SMTP_USER/SMTP_APP_PASSWORD no configurados")

    msg = EmailMessage()
    msg["Subject"] = "Licencia LUNA | Activación"
    msg["From"] = EMAIL_FROM or SMTP_USER
    msg["To"] = destinatario

    # Texto plano útil (no lo dejes vacío)
    msg.set_content(
        f"Tu licencia LUNA está activa.\n\n"
        f"Clave: {key}\n"
        f"Plan: {plan}\n"
        f"Máx. dispositivos: {max_devices}\n"
        f"Próxima renovación: {renovacion}\n"
        f"Suscripción: {subscription_id}\n"
    )
    msg.add_alternative(HTML_CONTENT, subtype="html")

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
            smtp.login(SMTP_USER, SMTP_APP_PASSWORD)
            smtp.send_message(msg)
        print("Correo enviado con éxito a", destinatario)
        return True
    except Exception as e:
        print("Error al enviar correo:", e)
        return False
    
@app.get("/paypal/verify-subscription")
async def verify_subscription(
    user_id: str,
    db: AsyncSession = Depends(get_db)
):
    # 1) Buscar última suscripción del usuario
    q = await db.execute(
        select(PaypalSubscription)
        .where(PaypalSubscription.user_id == user_id)
        .order_by(PaypalSubscription.created_at.desc())
        .limit(1)
    )
    sub = q.scalar_one_or_none()

    if not sub:
        return { "ok": False, "status": "NO_SUBSCRIPTION" }

    # 2) Consultar PayPal
    token = await get_access_token()

    async with httpx.AsyncClient(timeout=30) as client:
        r = await client.get(
            f"{PAYPAL_BASE_URL}/v1/billing/subscriptions/{sub.paypal_subscription_id}",
            headers={"Authorization": f"Bearer {token}"},
        )

    if r.status_code != 200:
        return { "ok": False, "status": "PAYPAL_ERROR" }

    data = r.json()
    paypal_status = data["status"]  # ACTIVE, CANCELLED, SUSPENDED...

    # 3) Buscar licencia usando subscription_id
    q = await db.execute(
        select(License)
        .where(License.user_id == sub.paypal_subscription_id)
        .limit(1)
    )
    license = q.scalar_one_or_none()

    if not license:
        return {
            "ok": False,
            "status": paypal_status,
            "msg": "LICENSE_NOT_FOUND"
        }

    return {
        "ok": paypal_status == "ACTIVE",
        "subscription_id": sub.paypal_subscription_id,
        "status": paypal_status,
        "license_key": license.license_key,
    }
    
# Verificar status del usuario

@app.get("/verify/user")
async def verify_user(
    _=Depends(require_internal_key),

    license_key: str = Query(..., min_length=5),
    force_refresh: bool = Query(False),
    db: AsyncSession = Depends(get_db),
):
    # 1) Buscar licencia
    q = await db.execute(select(License).where(License.license_key == license_key))
    lic = q.scalar_one_or_none()
    if not lic:
        raise HTTPException(status_code=404, detail="Licencia no encontrada")

    # 2) Resolver subscription_id (nuevo campo primero, fallback al user_id antiguo)
    subscription_id = (getattr(lic, "paypal_subscription_id", None) or getattr(lic, "user_id", None) or "").strip()
    if not subscription_id:
        return {
            "ok": True,
            "premium": False,
            "reason": "NO_SUBSCRIPTION_ID",
            "license": {"license_key": lic.license_key, "status_local": lic.status},
            "paypal": None,
        }

    # 3) Decisión rápida desde BD
    premium_local = compute_premium_from_local(lic)

    # 4) Si está fresco y no pidieron refresh: devuelve directo
    if not force_refresh and not is_stale(getattr(lic, "last_sync_at", None), VERIFY_TTL_HOURS):
        return {
            "ok": True,
            "premium": premium_local,
            "source": "CACHE",
            "license": {
                "license_key": lic.license_key,
                "status_local": lic.status,
                "subscription_id": subscription_id,
                "last_sync_at": lic.last_sync_at.isoformat() if lic.last_sync_at else None,
            },
            "paypal": {
                "status": lic.paypal_status,
                "last_payment_time": lic.last_payment_time.isoformat() if lic.last_payment_time else None,
                "last_payment_amount": str(lic.last_payment_amount) if lic.last_payment_amount is not None else None,
                "last_payment_currency": lic.last_payment_currency,
                "next_billing_time": lic.next_billing_time.isoformat() if lic.next_billing_time else None,
            },
        }

    # 5) Refrescar con PayPal (si se puede)
    try:
        data = await refresh_from_paypal(subscription_id)

        paypal_status = (data.get("status") or "").upper()

        billing_info = data.get("billing_info") or {}
        last_payment = billing_info.get("last_payment") or {}

        # Guardar en BD
        lic.user_id = subscription_id
        lic.paypal_status = paypal_status
        lic.last_payment_time = parse_iso(last_payment.get("time"))
        lic.last_payment_amount = (last_payment.get("amount") or {}).get("value")
        lic.last_payment_currency = (last_payment.get("amount") or {}).get("currency_code")
        lic.next_billing_time = parse_iso(billing_info.get("next_billing_time"))
        lic.last_sync_at = utcnow()

        # Sincronizar estado local básico
        lic.status = "active" if paypal_status == "ACTIVE" else "revoked"

        await db.commit()
        await db.refresh(lic)

        premium_final = compute_premium_from_local(lic)

        return {
            "ok": True,
            "premium": premium_final,
            "source": "PAYPAL_REFRESH",
            "license": {
                "license_key": lic.license_key,
                "status_local": lic.status,
                "subscription_id": subscription_id,
                "last_sync_at": lic.last_sync_at.isoformat() if lic.last_sync_at else None,
            },
            "paypal": {
                "status": lic.paypal_status,
                "last_payment_time": lic.last_payment_time.isoformat() if lic.last_payment_time else None,
                "last_payment_amount": str(lic.last_payment_amount) if lic.last_payment_amount is not None else None,
                "last_payment_currency": lic.last_payment_currency,
                "next_billing_time": lic.next_billing_time.isoformat() if lic.next_billing_time else None,
            },
        }

    except Exception as e:
        # 6) Si PayPal falla: usar cache si es confiable (grace window)
        if can_trust_cache(getattr(lic, "last_sync_at", None), PAYPAL_FAIL_GRACE_HOURS):
            return {
                "ok": True,
                "premium": premium_local,
                "source": "CACHE_FALLBACK",
                "warning": "PAYPAL_UNAVAILABLE_USING_CACHE",
                "license": {
                    "license_key": lic.license_key,
                    "status_local": lic.status,
                    "subscription_id": subscription_id,
                    "last_sync_at": lic.last_sync_at.isoformat() if lic.last_sync_at else None,
                },
                "paypal": {
                    "status": lic.paypal_status,
                    "last_payment_time": lic.last_payment_time.isoformat() if lic.last_payment_time else None,
                    "last_payment_amount": str(lic.last_payment_amount) if lic.last_payment_amount is not None else None,
                    "last_payment_currency": lic.last_payment_currency,
                    "next_billing_time": lic.next_billing_time.isoformat() if lic.next_billing_time else None,
                },
            }

        # Si no hay cache confiable: bloquear (seguridad)
        raise HTTPException(
            status_code=503,
            detail={
                "msg": "PayPal no disponible y no hay cache confiable. Intenta de nuevo.",
                "error": str(e),
            },
        )
  
# Vinculación
from typing import List
from uuid import UUID

PRIORIDAD_SYNC = {
    "create_company": 1,
    "actualizar_empresa": 1,

    "crear_usuario": 2,
    "actualizar_usuario": 2,

    "crear_caja": 3,
    "actualizar_caja": 3,

    "asignar_caja": 4,

    "crear_movimiento_caja": 5,
    "actualizar_movimiento_caja": 5,
}


from datetime import datetime, timezone, timedelta

def parse_datetime(value):
    if not value:
        return None

    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(timezone.utc)


def _registrar_alerta_stock(
    db,
    producto,
    stock_antes: Decimal,
    stock_despues: Decimal,
    stock_minimo: Decimal | None = None,
    movimiento_id=None,
):
    minimo = (
        stock_minimo
        if stock_minimo is not None
        else Decimal(str(producto.stock_minimo or 0))
    )

    if stock_despues <= 0:
        if stock_antes <= 0:
            return None
        tipo = "agotado"
    elif stock_antes > minimo and stock_despues <= minimo:
        tipo = "stock_bajo"
    else:
        return None

    alerta = AlertaStock(
        id=uuid.uuid4(),
        empresa_uuid=str(producto.empresa_uuid),
        producto_id=producto.id,
        movimiento_id=movimiento_id,
        tipo=tipo,
        stock_antes=stock_antes,
        stock_actual=stock_despues,
        stock_minimo=minimo,
    )
    db.add(alerta)

    return {
        "id": str(alerta.id),
        "empresa_uuid": str(producto.empresa_uuid),
        "producto_id": str(producto.id),
        "nombre_producto": producto.nombre,
        "tipo": tipo,
        "stock_antes": format(stock_antes.normalize(), "f"),
        "stock_actual": format(stock_despues.normalize(), "f"),
        "stock_minimo": format(minimo.normalize(), "f"),
        "movimiento_id": str(movimiento_id) if movimiento_id else None,
    }


async def _notificar_alerta_stock(alerta, background_tasks):
    if VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY:
        background_tasks.add_task(
            enviar_notificacion_entrada_stock,
            alerta["empresa_uuid"],
            alerta["producto_id"],
            alerta["nombre_producto"],
            alerta["stock_actual"],
            alerta["id"],
            alerta["tipo"],
        )
    else:
        logger.warning(
            "Push de alerta de stock omitido para producto %s: "
            "las claves VAPID no están configuradas",
            alerta["producto_id"],
        )

    try:
        await enviar_evento_empresa(
            alerta["empresa_uuid"],
            {
                "tipo": "notificacion",
                "accion": "alerta_stock",
                "notificacion": alerta,
            },
        )
    except Exception:
        logger.exception(
            "ERROR ENVIANDO EVENTO WEBSOCKET DE ALERTA DE STOCK"
        )


@app.post("/sync/batch")
async def sync_batch(
    items: List[dict],
    background_tasks: BackgroundTasks,
    authorization: str = Header(None),
    _=Depends(require_internal_key),
    db: AsyncSession = Depends(get_db),
):

    try:
        
        if not authorization:
            raise HTTPException(
                status_code=401,
                detail="Token requerido"
            )

        token = authorization.replace(
            "Bearer ",
            ""
        )

        # Solo verificar usuario si NO viene create_company
        tipos_inicializacion = {
            "create_company",
            "crear_unidad_medida",
            "crear_rol",
            "crear_rol_permiso",
            "crear_usuario_rol",
            "crear_metodo_pago"
        }
        
        eventos_ws = []
        resultados_stock = []
        notificaciones_stock = []
        alertas_stock = []

        requiere_usuario = any(
            item.get("type") not in tipos_inicializacion
            for item in items
        )

        if requiere_usuario:

            usuario_actual = await verificar_token(
                token,
                db
            )


        items_ordenados = sorted(
            items,
            key=lambda x: {
                "create_company": 1,
                "crear_unidad_medida": 2,
                "crear_rol": 3,
                "crear_rol_permiso": 4,
                "crear_usuario": 5,
                "crear_caja": 6,
                "asignar_caja": 7,
                "crear_cliente": 8,
                "crear_producto": 9,
                "crear_venta": 10,
                "movimiento_stock": 11,
                "crear_movimiento_caja": 12,
                "cerrar_caja": 13,
                "producto_sumarstock": 14,
                "producto_reducirstock": 15,
                "pago_actualizar": 16,
                "crear_cotizacion": 17,
            }.get(x["type"], 999)
        )
                
        print("ITEMS RECIBIDOS:")
        for item in items_ordenados:
            print(item["type"])

        for item in items_ordenados:

            item_type = item.get("type")
            payload = item.get("payload")

            if item_type == "create_company":

                uuid = payload["uuid"]

                q = await db.execute(
                    select(Company).where(Company.uuid == uuid)
                )

                exists = q.scalar_one_or_none()

                if not exists:

                    company = Company(
                        uuid=payload["uuid"],
                        nombre=payload.get("nombre"),
                        rnc=payload.get("rnc"),
                        telefono=payload.get("telefono"),
                        direccion=payload.get("direccion"),
                        ncf=payload.get("ncf"),
                    )

                    db.add(company)

                    await db.flush()

                await db.execute(
                    text("""
                        INSERT INTO empresa_sync_counters (
                            empresa_uuid
                        )
                        VALUES (
                            :empresa_uuid
                        )
                        ON CONFLICT (empresa_uuid) DO NOTHING
                    """),
                    {
                        "empresa_uuid": uuid
                    }
                )  
                    
            elif item_type == "actualizar_empresa":

                uuid = payload["uuid"]

                q = await db.execute(
                    select(Company).where(Company.uuid == uuid)
                )

                company = q.scalar_one_or_none()

                if company:

                    incoming_version = payload.get("version", 1)

                    # 🔥 conflicto simple (última escritura gana o puedes bloquear)
                    if incoming_version >= company.version:

                        company.nombre = payload.get("nombre")
                        company.telefono = payload.get("telefono")
                        company.rnc = payload.get("rnc")
                        company.direccion = payload.get("direccion")
                        company.ncf = payload.get("ncf")
                        company.facturas_electronicas = payload.get("facturas_electronicas")
                        company.uso_balanza = payload.get("uso_balanza")

                        company.version += 1
                        company.updated_at = datetime.now(timezone.utc)
                        
            elif item_type == "crear_usuario":

                user_uuid = UUID(
                    payload["id"]
                )

                q = await db.execute(
                    select(User).where(
                        User.id == user_uuid,
                        User.empresa_uuid ==
                        payload.get("empresa_uuid")
                    )
                )

                exists = (
                    q.scalar_one_or_none()
                )

                print(
                    "RAW ITEM:",
                    item
                )

                print(
                    "PAYLOAD TYPE:",
                    type(
                        item.get("payload")
                    )
                )

                if not exists:

                    user = User(
                        id=user_uuid,
                        empresa_uuid=payload.get(
                            "empresa_uuid"
                        ),
                        nombre=payload.get(
                            "nombre"
                        ),
                        usuario=payload.get(
                            "usuario"
                        ),
                        codigo=payload.get(
                            "codigo"
                        ),
                        activo=payload.get(
                            "activo",
                            True
                        ),
                        permitir_nube=payload.get(
                            "permitir_nube",
                            False
                        ),
                        deleted_at=None,
                    )

                    db.add(user)

                else:

                    exists.nombre = payload.get(
                        "nombre",
                        exists.nombre
                    )

                    exists.usuario = payload.get(
                        "usuario",
                        exists.usuario
                    )

                    exists.codigo = payload.get(
                        "codigo",
                        exists.codigo
                    )

                    exists.activo = payload.get(
                        "activo",
                        exists.activo
                    )

                    exists.permitir_nube = payload.get(
                        "permitir_nube",
                        exists.permitir_nube
                    )

                    exists.deleted_at = None

                    exists.sync_status = "synced"

                    exists.updated_at = (
                        datetime.now(timezone.utc)
                    )

                    if hasattr(
                        exists,
                        "version"
                    ):
                        exists.version = (
                            exists.version or 0
                        ) + 1
            
            elif item_type == "eliminar_usuario":
                usuario_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El usuario no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(User).where(
                        User.id == usuario_id,
                        User.empresa_uuid == empresa_uuid
                    )
                )

                usuario = q.scalar_one_or_none()

                if usuario:

                    sync_cursor = (
                        await obtener_siguiente_usuarios_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    usuario.deleted_at = datetime.now(
                        timezone.utc
                    )

                    usuario.activo = False

                    usuario.sync_status = "synced"

                    usuario.version += 1

                    usuario.sync_cursor = sync_cursor

                    usuario.updated_at = datetime.now(
                        timezone.utc
                    )

                    eventos_ws.append({
                        "tipo": "usuario_actualizado",
                        "accion": "usuario_eliminado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "usuario_id": str(
                            usuario_id
                        ),
                        "version": usuario.version
                    })

                    await db.commit()

                    await db.refresh(
                        usuario
                    )
              
            elif item_type == "actualizar_usuario":

                id = payload["id"]

                q = await db.execute(
                    select(User).where(User.id == id, User.empresa_uuid == payload.get("empresa_uuid"))
                )

                user = q.scalar_one_or_none()

                if user:

                    incoming_version = payload.get("version", 1)

                    if incoming_version >= user.version:

                        user.nombre = payload.get("nombre")
                        user.usuario = payload.get("usuario")
                     
                        user.activo = payload.get("activo")
                        user.permitir_nube = payload.get("permitir_nube")

                        user.version += 1
                        user.updated_at = datetime.now(timezone.utc)
                        
            elif item_type == "crear_usuario_rol":

                usuario_id = UUID(
                    payload["usuario_id"]
                )

                rol_id = UUID(
                    payload["rol_id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La relación usuario-rol no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(UsuarioRol).where(
                        UsuarioRol.usuario_id == usuario_id,
                        UsuarioRol.rol_id == rol_id,
                        UsuarioRol.empresa_uuid == empresa_uuid
                    )
                )

                usuario_rol = q.scalar_one_or_none()

                if not usuario_rol:

                    sync_cursor = (
                        await obtener_siguiente_usuario_roles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    usuario_rol = UsuarioRol(
                        usuario_id=usuario_id,
                        rol_id=rol_id,
                        empresa_uuid=empresa_uuid,
                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),
                        sync_cursor=sync_cursor,
                        sync_status="synced",
                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        ),
                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get("deleted_at")
                            else None
                        )
                    )

                    db.add(
                        usuario_rol
                    )

                    await db.flush()

                    eventos_ws.append({
                        "tipo": "usuario_rol_actualizado",
                        "accion": "rol_asignado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "usuario_id": str(
                            usuario_id
                        ),
                        "rol_id": str(
                            rol_id
                        ),
                        "version": usuario_rol.version
                    })

                else:

                    sync_cursor = (
                        await obtener_siguiente_usuario_roles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    usuario_rol.deleted_at = None

                    usuario_rol.sync_status = "synced"

                    usuario_rol.version = int(
                        payload.get(
                            "version",
                            usuario_rol.version + 1
                        )
                    )

                    usuario_rol.sync_cursor = sync_cursor

                    usuario_rol.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else datetime.now(timezone.utc)
                    )

                    await db.flush()

                    eventos_ws.append({
                        "tipo": "usuario_rol_actualizado",
                        "accion": "rol_asignado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "usuario_id": str(
                            usuario_id
                        ),
                        "rol_id": str(
                            rol_id
                        ),
                        "version": usuario_rol.version
                    })
             
                      
            elif item_type == "crear_caja":
                
                caja_uuid = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La caja no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(CajaConfig).where(
                        CajaConfig.id == caja_uuid,
                        CajaConfig.empresa_uuid == empresa_uuid
                    )
                )

                exists = q.scalar_one_or_none()

                if not exists:

                    sync_cursor = (
                        await obtener_siguiente_cajas_config_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    caja = CajaConfig(
                        id=caja_uuid,

                        empresa_uuid=empresa_uuid,

                        nombre=payload.get(
                            "nombre"
                        ),

                        activa=payload.get(
                            "activa",
                            True
                        ),

                        sync_status=payload.get(
                            "sync_status",
                            "synced"
                        ),

                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),

                        sync_cursor=sync_cursor,

                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get(
                                "deleted_at"
                            )
                            else None
                        ),

                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get(
                                "created_at"
                            )
                            else None
                        ),

                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get(
                                "updated_at"
                            )
                            else None
                        )
                    )

                    db.add(caja)
        
            elif item_type == "actualizar_caja":

                caja_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La caja no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(CajaConfig).where(
                        CajaConfig.id == caja_id,
                        CajaConfig.empresa_uuid == empresa_uuid
                    )
                )

                caja = q.scalar_one_or_none()

                if caja:

                    incoming_version = int(
                        payload.get(
                            "version",
                            caja.version + 1
                        )
                    )

                    sync_cursor = (
                        await obtener_siguiente_cajas_config_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    caja.nombre = payload.get(
                        "nombre"
                    )

                    caja.activa = payload.get(
                        "activa",
                        True
                    )

                    caja.sync_status = payload.get(
                        "sync_status",
                        "synced"
                    )

                    caja.version = incoming_version

                    caja.sync_cursor = sync_cursor

                    caja.deleted_at = (
                        parse_datetime(
                            payload["deleted_at"]
                        )
                        if payload.get("deleted_at")
                        else None
                    )

                    caja.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else None
                    )

                    eventos_ws.append({
                        "tipo": "caja_actualizada",
                        "accion": "actualizado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "caja_id": str(
                            caja_id
                        ),
                        "version": caja.version
                    })

                    await db.commit()

                    await db.refresh(
                        caja
                    )
              
            elif item_type == "crear_venta":

                venta_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La venta no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Venta).where(
                        Venta.id == venta_id,
                        Venta.empresa_uuid == empresa_uuid
                    )
                )

                exists = q.scalar_one_or_none()
                
                print("FECHAS RECIBIDAS EN SERVIDOR:", {
                    "fecha_raw": payload.get("fecha"),
                    "created_at_raw": payload.get("created_at"),
                    "updated_at_raw": payload.get("updated_at"),
                    "fecha_parseada": parse_datetime(payload.get("fecha")),
                    "created_at_parseada": parse_datetime(payload.get("created_at")),
                    "updated_at_parseada": parse_datetime(payload.get("updated_at")),
                })

                if not exists:

                    sync_cursor = (
                        await obtener_siguiente_ventas_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    venta = Venta(
                        id=venta_id,

                        empresa_uuid=empresa_uuid,

                        sync_cursor=sync_cursor,

                        cliente_id=(
                            UUID(payload["cliente_id"])
                            if payload.get("cliente_id")
                            else None
                        ),
                        
                        atendido_por=(
                                                    UUID(payload["atendido_por"])
                                                    if payload.get("atendido_por")
                                                    else None
                                                ),
                        
                        caja_id=(
                                                                            UUID(payload["caja_id"])
                                                                            if payload.get("caja_id")
                                                                            else None
                                                                        ),

                        total=Decimal(
                            str(
                                payload.get(
                                    "total",
                                    0
                                )
                            )
                        ),

                        monto_pagado=Decimal(
                            str(
                                payload.get(
                                    "monto_pagado",
                                    0
                                )
                            )
                        ),

                        monto_pendiente=Decimal(
                            str(
                                payload.get(
                                    "monto_pendiente",
                                    0
                                )
                            )
                        ),

                        cambio=Decimal(
                            str(
                                payload.get(
                                    "cambio",
                                    0
                                )
                            )
                        ),
                        
                        subtotal=Decimal(str(payload.get("subtotal", 0))),
                        itbis=Decimal(str(payload.get("itbis", 0))),
                        descuento_tipo=payload.get("descuento_tipo", "monto"),
                        descuento_porcentaje=Decimal(str(payload.get("descuento_porcentaje", 0))),
                        descuento_monto=Decimal(str(payload.get("descuento_monto", 0))),
                        

                        tipo_pago=payload.get(
                            "tipo_pago"
                        ),

                        fecha=(
                            parse_datetime(
                                payload["fecha"]
                            )
                            if payload.get("fecha")
                            else None
                        ),

                        fecha_vencimiento=(
                            parse_datetime(
                                payload["fecha_vencimiento"]
                            )
                            if payload.get(
                                "fecha_vencimiento"
                            )
                            else None
                        ),

                        estado=payload.get(
                            "estado",
                            "pendiente"
                        ),

                        observacion=payload.get(
                            "observacion"
                        ),

                        motivo_anulacion=payload.get(
                            "motivo_anulacion"
                        ),

                        sync_status=payload.get(
                            "sync_status",
                            "synced"
                        ),

                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),

                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get(
                                "deleted_at"
                            )
                            else None
                        )
                    )
                    
                    

                    db.add(venta)

                    await db.flush()

                    pagos = payload.get(
                        "pagos",
                        []
                    )

                    for pago_data in pagos:

                        pago_id = UUID(
                            pago_data["id"]
                        )

                        q_pago = await db.execute(
                            select(Pago).where(
                                Pago.id == pago_id,
                                Pago.empresa_uuid == empresa_uuid
                            )
                        )

                        pago_exists = (
                            q_pago.scalar_one_or_none()
                        )

                        if pago_exists:
                            continue

                        pago_cursor = (
                            await obtener_siguiente_pagos_cursor(
                                db,
                                empresa_uuid
                            )
                        )

                        pago = Pago(
                            id=pago_id,

                            empresa_uuid=empresa_uuid,

                            cliente_id=(
                                UUID(pago_data["cliente_id"])
                                if pago_data.get("cliente_id")
                                else None
                            ),

                            venta_id=venta_id,
                            
                            abono_global_id=(
                                UUID(pago_data["abono_global_id"])
                                if pago_data.get("abono_global_id")
                                else None
                            ),

                            metodo_pago_id=UUID(
                                pago_data["metodo_pago_id"]
                            ),

                            monto=Decimal(
                                str(
                                    pago_data.get(
                                        "monto",
                                        0
                                    )
                                )
                            ),

                            referencia=pago_data.get(
                                "referencia"
                            ),

                            autorizacion=pago_data.get(
                                "autorizacion"
                            ),

                            ultimos_4=pago_data.get(
                                "ultimos_4"
                            ),

                            banco=pago_data.get(
                                "banco"
                            ),

                            observacion=pago_data.get(
                                "observacion"
                            ),

                            estado=pago_data.get(
                                "estado",
                                "aprobado"
                            ),

                            fecha=(
                                parse_datetime(
                                    pago_data["fecha"]
                                )
                                if pago_data.get("fecha")
                                else None
                            ),

                            sync_status=pago_data.get(
                                "sync_status",
                                "synced"
                            ),

                            version=int(
                                pago_data.get(
                                    "version",
                                    1
                                )
                            ),

                            deleted_at=(
                                parse_datetime(
                                    pago_data["deleted_at"]
                                )
                                if pago_data.get(
                                    "deleted_at"
                                )
                                else None
                            ),

                            created_at=(
                                parse_datetime(
                                    pago_data["created_at"]
                                )
                                if pago_data.get(
                                    "created_at"
                                )
                                else None
                            ),

                            updated_at=(
                                parse_datetime(
                                    pago_data["updated_at"]
                                )
                                if pago_data.get(
                                    "updated_at"
                                )
                                else None
                            ),

                            sync_cursor=pago_cursor
                        )

                        db.add(pago)
    
                    detalles = payload.get(
                        "detalles",
                        []
                    )

                    for detalle_data in detalles:

                        detalle_id = UUID(
                            detalle_data["id"]
                        )

                        q_detalle = await db.execute(
                            select(VentaDetalle).where(
                                VentaDetalle.id == detalle_id,
                                VentaDetalle.empresa_uuid == empresa_uuid
                            )
                        )

                        detalle_exists = (
                            q_detalle.scalar_one_or_none()
                        )

                        if detalle_exists:
                            continue

                        detalle_cursor = (
                            await obtener_siguiente_venta_detalle_cursor(
                                db,
                                empresa_uuid
                            )
                        )

                        detalle = VentaDetalle(
                            id=detalle_id,

                            empresa_uuid=empresa_uuid,

                            venta_id=venta_id,

                            producto_id=UUID(
                                detalle_data["producto_id"]
                            ),

                            cantidad=Decimal(
                                str(
                                    detalle_data.get(
                                        "cantidad",
                                        0
                                    )
                                )
                            ),

                            precio_unitario=Decimal(
                                str(
                                    detalle_data.get(
                                        "precio_unitario",
                                        0
                                    )
                                )
                            ),

                            subtotal=Decimal(
                                str(
                                    detalle_data.get(
                                        "subtotal",
                                        0
                                    )
                                )
                            ),
                            
                            descuento_tipo=detalle_data.get(
                                "descuento_tipo",
                                "monto"
                            ),

                            descuento_porcentaje=Decimal(
                                str(
                                    detalle_data.get(
                                        "descuento_porcentaje",
                                        0
                                    )
                                )
                            ),

                            descuento_monto=Decimal(
                                str(
                                    detalle_data.get(
                                        "descuento_monto",
                                        0
                                    )
                                )
                            ),

                            descuentos_promocionales=(
                                detalle_data.get(
                                    "descuentos_promocionales",
                                    []
                                ) or []
                            ),

                            tasa_itbis=Decimal(
                                str(
                                    detalle_data.get(
                                        "tasa_itbis",
                                        0
                                    )
                                )
                            ),
                            
                         

                            itbis_neto=Decimal(
                                str(detalle_data.get("itbis_neto", detalle_data.get("itbis", 0)))
                            ),

                            reduccion_itbis=Decimal(
                                str(detalle_data.get("reduccion_itbis", 0))
                            ),

                            base_imponible=Decimal(
                                str(detalle_data.get("base_imponible", 0))
                            ),

                            descuento_global_asignado=Decimal(
                                str(detalle_data.get("descuento_global_asignado", 0))
                            ),
                                                        
                            itbis=Decimal(str(detalle_data.get("itbis", 0))),
                            
                            total=Decimal(str(detalle_data.get("total", 0))),
                            
                            
                            sync_status=detalle_data.get(
                                "sync_status",
                                "synced"
                            ),

                            version=int(
                                detalle_data.get(
                                    "version",
                                    1
                                )
                            ),

                            sync_cursor=detalle_cursor,

                            deleted_at=(
                                parse_datetime(
                                    detalle_data["deleted_at"]
                                )
                                if detalle_data.get(
                                    "deleted_at"
                                )
                                else None
                            ),

                            created_at=(
                                parse_datetime(
                                    detalle_data["created_at"]
                                )
                                if detalle_data.get(
                                    "created_at"
                                )
                                else None
                            ),

                            updated_at=(
                                parse_datetime(
                                    detalle_data["updated_at"]
                                )
                                if detalle_data.get(
                                    "updated_at"
                                )
                                else None
                            )
                        )

                        db.add(detalle)

                # A sale can be sent again after an abono.  The sale id and
                # every payment id are stable, so this is an idempotent upsert
                # rather than a second sale or a duplicate payment.
                if exists:
                    version_recibida = int(payload.get("version", 1))

                    if version_recibida > exists.version:
                        exists.monto_pagado = Decimal(str(payload.get("monto_pagado", 0)))
                        exists.monto_pendiente = Decimal(str(payload.get("monto_pendiente", 0)))
                        exists.cambio = Decimal(str(payload.get("cambio", 0)))
                        exists.estado = payload.get("estado", exists.estado)
                        exists.sync_status = "synced"
                        exists.version = version_recibida
                        exists.updated_at = parse_datetime(payload["updated_at"]) if payload.get("updated_at") else datetime.now(timezone.utc)
                        exists.sync_cursor = await obtener_siguiente_ventas_cursor(db, empresa_uuid)

                    for pago_data in payload.get("pagos", []):
                        pago_id = UUID(pago_data["id"])
                        pago_q = await db.execute(
                            select(Pago).where(
                                Pago.id == pago_id,
                                Pago.empresa_uuid == empresa_uuid
                            )
                        )

                        if pago_q.scalar_one_or_none():
                            continue

                        pago = Pago(
                            id=pago_id,
                            empresa_uuid=empresa_uuid,
                            cliente_id=UUID(pago_data["cliente_id"]) if pago_data.get("cliente_id") else None,
                            venta_id=venta_id,
                            metodo_pago_id=UUID(pago_data["metodo_pago_id"]),
                            monto=Decimal(str(pago_data.get("monto", 0))),
                            referencia=pago_data.get("referencia"),
                            autorizacion=pago_data.get("autorizacion"),
                            ultimos_4=pago_data.get("ultimos_4"),
                            banco=pago_data.get("banco"),
                            observacion=pago_data.get("observacion"),
                            estado=pago_data.get("estado", "aprobado"),
                            fecha=parse_datetime(pago_data["fecha"]) if pago_data.get("fecha") else datetime.now(timezone.utc),
                            sync_status="synced",
                            version=int(pago_data.get("version", 1)),
                            deleted_at=parse_datetime(pago_data["deleted_at"]) if pago_data.get("deleted_at") else None,
                            created_at=parse_datetime(pago_data["created_at"]) if pago_data.get("created_at") else datetime.now(timezone.utc),
                            updated_at=parse_datetime(pago_data["updated_at"]) if pago_data.get("updated_at") else datetime.now(timezone.utc),
                            sync_cursor=await obtener_siguiente_pagos_cursor(db, empresa_uuid)
                        )
                        db.add(pago)
                        
                eventos_ws.append({
                    "tipo": "venta_actualizada",
                    "accion": "crear_venta" if not exists else "actualizar",

                    "empresa_uuid": str(empresa_uuid),
                    "venta_id": str(venta_id),

                    "version": venta.version if not exists else exists.version,
                    "sync_cursor": venta.sync_cursor if not exists else exists.sync_cursor,

                    "venta": {
                        "id": str(venta_id),
                        "cliente_id": payload.get("cliente_id"),
                        "atendido_por": payload.get("atendido_por"),
                        "caja_id": payload.get("caja_id"),

                        "subtotal": payload.get("subtotal", 0),
                        "itbis": payload.get("itbis", 0),
                        "total": payload.get("total", 0),

                        "monto_pagado": payload.get("monto_pagado", 0),
                        "monto_pendiente": payload.get("monto_pendiente", 0),
                        "cambio": payload.get("cambio", 0),

                        "descuento_tipo": payload.get("descuento_tipo"),
                        "descuento_porcentaje": payload.get("descuento_porcentaje", 0),
                        "descuento_monto": payload.get("descuento_monto", 0),

                        "tipo_pago": payload.get("tipo_pago"),
                        "estado": payload.get("estado"),
                        "fecha": payload.get("fecha"),
                        "fecha_vencimiento": payload.get("fecha_vencimiento"),
                        "observacion": payload.get("observacion")
                    },

                    "pagos": payload.get("pagos", []),
                    "detalles": payload.get("detalles", [])
                })
                
                print("Evento enviado")
            
            elif item_type == "movimiento_stock":

                movimiento_id = UUID(payload["id"])
                operacion_id = UUID(payload["operacion_id"])
                producto_id = UUID(payload["producto_id"])
                empresa_uuid = str(payload["empresa_uuid"])

                cantidad = Decimal(
                    str(payload.get("cantidad", 0))
                )

                if cantidad == 0:
                    raise ValueError(
                        "El movimiento de stock no puede tener cantidad 0"
                    )

                resultado_producto = await db.execute(
                    select(Producto)
                    .where(
                        Producto.id == producto_id,
                        Producto.empresa_uuid == empresa_uuid
                    )
                    .with_for_update()
                )

                producto = resultado_producto.scalar_one_or_none()

                if not producto:
                    raise ValueError(
                        f"No existe el producto {producto_id}"
                    )

                movimiento_existente = await db.execute(
                    select(HistorialStock).where(
                        HistorialStock.movimiento_id == movimiento_id,
                        HistorialStock.empresa_uuid == empresa_uuid
                    )
                )

                historial_existente = movimiento_existente.scalar_one_or_none()

                if historial_existente:
                    resultados_stock.append({
                        "id": item.get("id"),
                        "type": item_type,
                        "success": True,
                        "movement_id": str(movimiento_id),
                        "sync_cursor": historial_existente.sync_cursor
                    })

                    print(
                        "MOVIMIENTO STOCK YA PROCESADO:",
                        movimiento_id,
                        "CURSOR:",
                        historial_existente.sync_cursor
                    )

                    continue

                resultado_cursor = await db.execute(
                    text("""
                        INSERT INTO empresa_sync_counters (
                            empresa_uuid,
                            historial_stock_cursor
                        )
                        VALUES (
                            :empresa_uuid,
                            1
                        )
                        ON CONFLICT (empresa_uuid)
                        DO UPDATE SET
                            historial_stock_cursor =
                                empresa_sync_counters.historial_stock_cursor + 1
                        RETURNING historial_stock_cursor
                    """),
                    {
                        "empresa_uuid": empresa_uuid
                    }
                )

                sync_cursor = resultado_cursor.scalar_one()

                stock_actual = Decimal(
                    str(producto.stock or 0)
                )

                nuevo_stock = stock_actual + cantidad

                producto.stock = nuevo_stock
                if cantidad < 0:
                    alerta_stock = _registrar_alerta_stock(
                        db,
                        producto,
                        stock_actual,
                        nuevo_stock,
                        movimiento_id=movimiento_id,
                    )
                    if alerta_stock:
                        alertas_stock.append(alerta_stock)

                tipo_movimiento = (
                    "entrada"
                    if cantidad > 0
                    else "salida"
                )

                historial = HistorialStock(
                    movimiento_id=movimiento_id,
                    operacion_id=operacion_id,
                    empresa_uuid=empresa_uuid,
                    producto_id=producto_id,
                    tipo_movimiento=tipo_movimiento,
                    cantidad=cantidad,
                    stock_antes=stock_actual,
                    stock_despues=nuevo_stock,
                    referencia=payload.get("referencia"),
                    usuario_id=(
                        UUID(payload["usuario_id"])
                        if payload.get("usuario_id")
                        else None
                    ),
                    sync_cursor=sync_cursor
                )

                db.add(historial)

                await db.flush()
                
                resultados_stock.append({
                    "id": item.get("id"),
                    "type": item_type,
                    "success": True,
                    "movement_id": str(movimiento_id),
                    "sync_cursor": sync_cursor
                })

                eventos_ws.append({
                    "tipo": "producto_actualizado",
                    "accion": "stock_actualizado",

                    "movimiento_id": str(movimiento_id),
                    "operacion_id": str(operacion_id),

                    "empresa_uuid": str(producto.empresa_uuid),
                    "producto_id": str(producto.id),

                    "cantidad": float(cantidad),
                    "tipo_movimiento": tipo_movimiento,

                    "stock_antes": float(stock_actual),
                    "stock_despues": float(nuevo_stock),

                    "referencia": payload.get("referencia"),

                    "usuario_id": (
                        str(
                            UUID(payload["usuario_id"])
                        )
                        if payload.get("usuario_id")
                        else None
                    ),

                    "codigo_barras": producto.codigo_barras,
                    "codigo_balanza": producto.codigo_balanza,
                    "codigo_interno": producto.codigo_interno,

                    "es_balanza": producto.es_balanza,

                    "nombre": producto.nombre,

                    "precio": float(producto.precio or 0),
                    "costo": float(producto.costo or 0),

                    "stock": float(nuevo_stock),
                    "stock_minimo": float(producto.stock_minimo or 0),

                    "itbis": float(producto.itbis or 0),

                    "unidad_id": (
                        str(producto.unidad_id)
                        if producto.unidad_id
                        else None
                    ),

                    "activo": producto.activo,

                    "sync_status": producto.sync_status,

                    "deleted_at": (
                        producto.deleted_at.isoformat()
                        if producto.deleted_at
                        else None
                    ),

                    "version": producto.version,

                    "updated_at": (
                        producto.updated_at.isoformat()
                        if producto.updated_at
                        else None
                    ),

                    "created_at": (
                        producto.created_at.isoformat()
                        if producto.created_at
                        else None
                    ),

                    "sync_cursor": sync_cursor
                })

                print(
                    "STOCK SINCRONIZADO:",
                    {
                        "producto_id": str(producto_id),
                        "cantidad": float(cantidad),
                        "stock_antes": float(stock_actual),
                        "stock_despues": float(nuevo_stock),
                        "movimiento_id": str(movimiento_id),
                        "sync_cursor": sync_cursor
                    }
                )
      
      
            
            elif item_type == "producto_sumarstock":
                producto_id = UUID(payload["producto_id"])
                empresa_uuid = str(payload["empresa_uuid"])

                cantidad = Decimal(
                    str(payload.get("cantidad", 0))
                )

                if cantidad <= 0:
                    raise ValueError(
                        "La cantidad para sumar stock debe ser mayor que 0"
                    )

                resultado_producto = await db.execute(
                    select(Producto)
                    .where(
                        Producto.id == producto_id,
                        Producto.empresa_uuid == empresa_uuid
                    )
                    .with_for_update()
                )

                producto = resultado_producto.scalar_one_or_none()

                if not producto:
                    raise ValueError(
                        f"No existe el producto {producto_id}"
                    )

                movimiento_id = UUID(payload["movimiento_id"])

                movimiento_existente = await db.execute(
                    select(HistorialStock).where(
                        HistorialStock.movimiento_id == movimiento_id,
                        HistorialStock.empresa_uuid == empresa_uuid
                    )
                )

                historial_existente = movimiento_existente.scalar_one_or_none()

                if historial_existente:
                    if historial_existente.sync_cursor is None:
                        raise ValueError(
                            f"El movimiento {movimiento_id} ya existe, "
                            "pero no tiene sync_cursor asignado"
                        )

                    resultados_stock.append({
                        "id": item.get("id"),
                        "type": item_type,
                        "success": True,
                        "movement_id": str(movimiento_id),
                        "sync_cursor": historial_existente.sync_cursor
                    })

                    print(
                        "PRODUCTO SUMAR STOCK YA PROCESADO:",
                        movimiento_id,
                        "CURSOR:",
                        historial_existente.sync_cursor
                    )

                    continue

                resultado_cursor = await db.execute(
                    text("""
                        INSERT INTO empresa_sync_counters (
                            empresa_uuid,
                            historial_stock_cursor
                        )
                        VALUES (
                            :empresa_uuid,
                            1
                        )
                        ON CONFLICT (empresa_uuid)
                        DO UPDATE SET
                            historial_stock_cursor =
                                empresa_sync_counters.historial_stock_cursor + 1
                        RETURNING historial_stock_cursor
                    """),
                    {
                        "empresa_uuid": empresa_uuid
                    }
                )

                sync_cursor = resultado_cursor.scalar_one()

                stock_actual = Decimal(
                    str(producto.stock or 0)
                )

                nuevo_stock = stock_actual + cantidad

                producto.stock = nuevo_stock
                alerta_stock = _registrar_alerta_stock(
                    db,
                    producto,
                    stock_actual,
                    nuevo_stock,
                    movimiento_id=movimiento_id,
                )
                if alerta_stock:
                    alertas_stock.append(alerta_stock)

                historial = HistorialStock(
                    movimiento_id=movimiento_id,
                    operacion_id=(
                        UUID(payload["operacion_id"])
                        if payload.get("operacion_id")
                        else None
                    ),
                    empresa_uuid=empresa_uuid,
                    producto_id=producto_id,
                    tipo_movimiento="entrada",
                    cantidad=cantidad,
                    stock_antes=stock_actual,
                    stock_despues=nuevo_stock,
                    referencia=payload.get(
                        "referencia",
                        "Entrada de inventario"
                    ),
                    usuario_id=(
                        UUID(payload["usuario_id"])
                        if payload.get("usuario_id")
                        else None
                    ),
                    sync_cursor=sync_cursor
                )

                db.add(historial)

                await db.flush()

                resultados_stock.append({
                    "id": item.get("id"),
                    "type": item_type,
                    "success": True,
                    "movement_id": str(movimiento_id),
                    "sync_cursor": sync_cursor
                })

                eventos_ws.append({
                    "tipo": "producto_actualizado",
                    "accion": "stock_actualizado",

                    "movimiento_id": str(movimiento_id),

                    "operacion_id": (
                        str(payload["operacion_id"])
                        if payload.get("operacion_id")
                        else None
                    ),

                    "empresa_uuid": str(producto.empresa_uuid),
                    "producto_id": str(producto.id),

                    "cantidad": float(cantidad),
                    "tipo_movimiento": "entrada",

                    "stock_antes": float(stock_actual),
                    "stock_despues": float(nuevo_stock),

                    "referencia": payload.get(
                        "referencia",
                        "Entrada de inventario"
                    ),

                    "usuario_id": (
                        str(UUID(payload["usuario_id"]))
                        if payload.get("usuario_id")
                        else None
                    ),

                    "codigo_barras": producto.codigo_barras,
                    "codigo_balanza": producto.codigo_balanza,
                    "codigo_interno": producto.codigo_interno,

                    "es_balanza": producto.es_balanza,

                    "nombre": producto.nombre,

                    "precio": float(producto.precio or 0),
                    "costo": float(producto.costo or 0),

                    "stock": float(nuevo_stock),
                    "stock_minimo": float(
                        producto.stock_minimo or 0
                    ),

                    "itbis": float(producto.itbis or 0),

                    "unidad_id": (
                        str(producto.unidad_id)
                        if producto.unidad_id
                        else None
                    ),

                    "activo": producto.activo,

                    "sync_status": producto.sync_status,

                    "deleted_at": (
                        producto.deleted_at.isoformat()
                        if producto.deleted_at
                        else None
                    ),

                    "version": producto.version,

                    "updated_at": (
                        producto.updated_at.isoformat()
                        if producto.updated_at
                        else None
                    ),

                    "created_at": (
                        producto.created_at.isoformat()
                        if producto.created_at
                        else None
                    ),

                    "sync_cursor": sync_cursor
                })

                """ notificaciones_stock.append({
                    "empresa_uuid": str(producto.empresa_uuid),
                    "producto_uuid": str(producto.id),
                    "nombre_producto": producto.nombre,
                    "cantidad": str(cantidad),
                    "movimiento_id": str(movimiento_id),
                })
                """
                print(
                    "PRODUCTO SUMAR STOCK SINCRONIZADO:",
                    {
                        "producto_id": str(producto_id),
                        "cantidad": float(cantidad),
                        "stock_antes": float(stock_actual),
                        "stock_despues": float(nuevo_stock),
                        "movimiento_id": str(movimiento_id),
                        "sync_cursor": sync_cursor
                    }
                )


            elif item_type == "producto_reducirstock":
                producto_id = UUID(payload["producto_id"])
                empresa_uuid = str(payload["empresa_uuid"])

                cantidad = Decimal(
                    str(payload.get("cantidad", 0))
                )

                if cantidad >= 0:
                    raise ValueError(
                        "La cantidad para reducir stock debe ser menor que 0"
                    )

                resultado_producto = await db.execute(
                    select(Producto)
                    .where(
                        Producto.id == producto_id,
                        Producto.empresa_uuid == empresa_uuid
                    )
                    .with_for_update()
                )

                producto = resultado_producto.scalar_one_or_none()

                if not producto:
                    raise ValueError(
                        f"No existe el producto {producto_id}"
                    )

                movimiento_id = UUID(payload["movimiento_id"])

                movimiento_existente = await db.execute(
                    select(HistorialStock).where(
                        HistorialStock.movimiento_id == movimiento_id,
                        HistorialStock.empresa_uuid == empresa_uuid
                    )
                )

                historial_existente = movimiento_existente.scalar_one_or_none()

                if historial_existente:
                    if historial_existente.sync_cursor is None:
                        raise ValueError(
                            f"El movimiento {movimiento_id} ya existe, "
                            "pero no tiene sync_cursor asignado"
                        )

                    resultados_stock.append({
                        "id": item.get("id"),
                        "type": item_type,
                        "success": True,
                        "movement_id": str(movimiento_id),
                        "sync_cursor": historial_existente.sync_cursor
                    })

                    print(
                        "PRODUCTO REDUCIR STOCK YA PROCESADO:",
                        movimiento_id,
                        "CURSOR:",
                        historial_existente.sync_cursor
                    )

                    continue

                resultado_cursor = await db.execute(
                    text("""
                        INSERT INTO empresa_sync_counters (
                            empresa_uuid,
                            historial_stock_cursor
                        )
                        VALUES (
                            :empresa_uuid,
                            1
                        )
                        ON CONFLICT (empresa_uuid)
                        DO UPDATE SET
                            historial_stock_cursor =
                                empresa_sync_counters.historial_stock_cursor + 1
                        RETURNING historial_stock_cursor
                    """),
                    {
                        "empresa_uuid": empresa_uuid
                    }
                )

                sync_cursor = resultado_cursor.scalar_one()

                stock_actual = Decimal(
                    str(producto.stock or 0)
                )

                cantidad_reducir = abs(cantidad)

                if stock_actual < cantidad_reducir:
                    raise ValueError(
                        f"Stock insuficiente. "
                        f"Stock actual: {stock_actual}, "
                        f"cantidad a reducir: {cantidad_reducir}"
                    )

                nuevo_stock = stock_actual + cantidad

                producto.stock = nuevo_stock

                historial = HistorialStock(
                    movimiento_id=movimiento_id,
                    operacion_id=(
                        UUID(payload["operacion_id"])
                        if payload.get("operacion_id")
                        else None
                    ),
                    empresa_uuid=empresa_uuid,
                    producto_id=producto_id,
                    tipo_movimiento="salida",
                    cantidad=cantidad,
                    stock_antes=stock_actual,
                    stock_despues=nuevo_stock,
                    referencia=payload.get(
                        "referencia",
                        "Salida de inventario"
                    ),
                    usuario_id=(
                        UUID(payload["usuario_id"])
                        if payload.get("usuario_id")
                        else None
                    ),
                    sync_cursor=sync_cursor
                )

                db.add(historial)

                await db.flush()
                
                resultados_stock.append({
                    "id": item.get("id"),
                    "type": item_type,
                    "success": True,
                    "movement_id": str(movimiento_id),
                    "sync_cursor": sync_cursor
                })

                eventos_ws.append({
                    "tipo": "producto_actualizado",
                    "accion": "stock_actualizado",

                    "movimiento_id": str(movimiento_id),

                    "operacion_id": (
                        str(payload["operacion_id"])
                        if payload.get("operacion_id")
                        else None
                    ),

                    "empresa_uuid": str(producto.empresa_uuid),
                    "producto_id": str(producto.id),

                    "cantidad": float(cantidad),
                    "tipo_movimiento": "salida",

                    "stock_antes": float(stock_actual),
                    "stock_despues": float(nuevo_stock),

                    "referencia": payload.get(
                        "referencia",
                        "Salida de inventario"
                    ),

                    "usuario_id": (
                        str(UUID(payload["usuario_id"]))
                        if payload.get("usuario_id")
                        else None
                    ),

                    "codigo_barras": producto.codigo_barras,
                    "codigo_balanza": producto.codigo_balanza,
                    "codigo_interno": producto.codigo_interno,

                    "es_balanza": producto.es_balanza,

                    "nombre": producto.nombre,

                    "precio": float(producto.precio or 0),
                    "costo": float(producto.costo or 0),

                    "stock": float(nuevo_stock),
                    "stock_minimo": float(
                        producto.stock_minimo or 0
                    ),

                    "itbis": float(producto.itbis or 0),

                    "unidad_id": (
                        str(producto.unidad_id)
                        if producto.unidad_id
                        else None
                    ),

                    "activo": producto.activo,

                    "sync_status": producto.sync_status,

                    "deleted_at": (
                        producto.deleted_at.isoformat()
                        if producto.deleted_at
                        else None
                    ),

                    "version": producto.version,

                    "updated_at": (
                        producto.updated_at.isoformat()
                        if producto.updated_at
                        else None
                    ),

                    "created_at": (
                        producto.created_at.isoformat()
                        if producto.created_at
                        else None
                    ),

                    "sync_cursor": sync_cursor
                })

                print(
                    "PRODUCTO REDUCIR STOCK SINCRONIZADO:",
                    {
                        "producto_id": str(producto_id),
                        "cantidad": float(cantidad),
                        "stock_antes": float(stock_actual),
                        "stock_despues": float(nuevo_stock),
                        "movimiento_id": str(movimiento_id),
                        "sync_cursor": sync_cursor
                    }
                )
            
            elif item_type == "crear_movimiento_caja":

                movimiento_id = UUID(payload["id"])

                empresa_uuid = payload.get("empresa_uuid")

                if not empresa_uuid:
                    raise ValueError(
                        "El movimiento de caja no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(CajaMovimiento).where(
                        CajaMovimiento.id == movimiento_id,
                        CajaMovimiento.empresa_uuid == empresa_uuid
                    )
                )

                exists = q.scalar_one_or_none()

                if not exists:

                    sync_cursor = (
                        await obtener_siguiente_caja_movimientos_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    movimiento = CajaMovimiento(
                        id=movimiento_id,

                        empresa_uuid=empresa_uuid,

                        caja_id=UUID(
                            payload["caja_id"]
                        ),

                        usuario_id=(
                            UUID(payload["usuario_id"])
                            if payload.get("usuario_id")
                            else None
                        ),

                        venta_id=(
                            UUID(payload["venta_id"])
                            if payload.get("venta_id")
                            else None
                        ),

                        tipo=payload.get("tipo"),

                        monto=Decimal(
                            str(
                                payload.get(
                                    "monto",
                                    0
                                )
                            )
                        ),

                        descripcion=payload.get(
                            "descripcion"
                        ),

                        solicitado_por=(
                            UUID(payload["solicitado_por"])
                            if payload.get("solicitado_por")
                            else None
                        ),

                        autorizado_por=(
                            UUID(payload["autorizado_por"])
                            if payload.get("autorizado_por")
                            else None
                        ),

                        requiere_autorizacion=bool(
                            payload.get(
                                "requiere_autorizacion",
                                False
                            )
                        ),

                        estado_autorizacion=payload.get(
                            "estado_autorizacion",
                            "no_requiere"
                        ),

                        fecha_autorizacion=(
                            parse_datetime(
                                payload.get(
                                    "fecha_autorizacion"
                                )
                            )
                            if payload.get(
                                "fecha_autorizacion"
                            )
                            else None
                        ),

                        sync_status=payload.get(
                            "sync_status",
                            "synced"
                        ),

                        sync_cursor=sync_cursor
                    )

                    db.add(movimiento)     
            
                    
            elif item_type == "resolver_movimiento_caja":
                movimiento_id = UUID(payload["id"])

                q = await db.execute(
                    select(CajaMovimiento).where(
                        CajaMovimiento.id == movimiento_id,
                        CajaMovimiento.empresa_uuid == payload.get("empresa_uuid")
                    )
                )

                movimiento = q.scalar_one_or_none()

                if movimiento:

                    movimiento.estado_autorizacion = payload.get(
                        "estado_autorizacion",
                        movimiento.estado_autorizacion
                    )

                    movimiento.autorizado_por = (
                        UUID(payload["autorizado_por"])
                        if payload.get("autorizado_por")
                        else None
                    )

                    movimiento.fecha_autorizacion = (
                        parse_datetime(
                            payload.get("fecha_autorizacion")
                        )
                        if payload.get("fecha_autorizacion")
                        else None
                    )

                    movimiento.sync_status = payload.get(
                        "sync_status",
                        "synced"
                    )

                    movimiento.updated_at = datetime.now(timezone.utc)

                    print(
                        "MOVIMIENTO RESUELTO:",
                        movimiento.id,
                        movimiento.estado_autorizacion
                    )

            elif item_type == "actualizar_movimiento_caja":

                movimiento_id = UUID(payload["id"])

                q = await db.execute(
                    select(CajaMovimiento).where(
                        CajaMovimiento.id == movimiento_id,
                        CajaMovimiento.empresa_uuid == payload.get("empresa_uuid")
                    )
                )

                movimiento = q.scalar_one_or_none()

                if movimiento:

                    movimiento.tipo = payload.get("tipo")
                    movimiento.monto = payload.get("monto")
                    movimiento.descripcion = payload.get("descripcion")

                    movimiento.usuario_id = (
                        UUID(payload["usuario_id"])
                        if payload.get("usuario_id")
                        else None
                    )

                    movimiento.venta_id = payload.get("venta_id")

                    movimiento.autorizado_por = (
                        UUID(payload["autorizado_por"])
                        if payload.get("autorizado_por")
                        else None
                    )

                    movimiento.sync_status = payload.get(
                        "sync_status",
                        "synced"
                    )

                    movimiento.updated_at = datetime.now(timezone.utc)
            
            elif item_type == "asignar_caja":

                    caja_id = UUID(payload["id"])

                    q = await db.execute(
                        select(Caja).where(
                            Caja.id == caja_id,
                            Caja.empresa_uuid == payload.get("empresa_uuid")
                        )
                    )

                    exists = q.scalar_one_or_none()

                    if not exists:

                        sync_cursor = (
                            await obtener_siguiente_cajas_cursor(
                                db,
                                payload.get("empresa_uuid")
                            )
                        )

                        fecha_apertura = (
                            parse_datetime(
                                payload["fecha_apertura"]
                            )
                            if payload.get("fecha_apertura")
                            else None
                        )

                        updated_at = (
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        )

                        created_at = (
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        )

                        caja = Caja(
                            id=caja_id,

                            empresa_uuid=
                                payload.get("empresa_uuid"),

                            caja_config_id=
                                UUID(payload["caja_config_id"]),

                            numero_sesion=
                                int(
                                    payload.get(
                                        "numero_sesion",
                                        1
                                    )
                                ),

                            usuario_id=
                                UUID(payload["usuario_id"]),

                            monto_inicial=Decimal(
                                str(
                                    payload.get(
                                        "monto_inicial",
                                        0
                                    )
                                )
                            ),

                            observacion=
                                payload.get("observacion"),

                            estado=
                                payload.get(
                                    "estado",
                                    "abierta"
                                ),

                            fecha_apertura=
                                fecha_apertura,

                            sync_cursor=
                                sync_cursor,

                            sync_status=
                                "synced",

                            version=
                                int(
                                    payload.get(
                                        "version",
                                        1
                                    )
                                ),

                            updated_at=
                                updated_at,

                            created_at=
                                created_at
                        )
                        
                       

                        db.add(caja)

                        await db.flush()
                        
                        eventos_ws.append({
                            "tipo": "caja_asignada",
                            "accion": "asignar_caja",
                            "empresa_uuid": str(caja.empresa_uuid),
                            "caja_id": str(caja.id),
                            "usuario_id": str(caja.usuario_id),
                            "version": caja.version,
                            "sync_cursor": caja.sync_cursor
                        })
            
            elif item_type == "cerrar_caja":

                caja_id = UUID(payload["id"])

                q = await db.execute(
                    select(Caja).where(
                        Caja.id == caja_id,
                        Caja.empresa_uuid ==
                            payload["empresa_uuid"]
                    )
                )

                print(
                    "CERRAR CAJA:",
                    payload
                )

                caja = q.scalar_one_or_none()

                if caja:

                    sync_cursor = (
                        await obtener_siguiente_cajas_cursor(
                            db,
                            payload["empresa_uuid"]
                        )
                    )

                    caja.estado = "cerrada"

                    caja.fecha_cierre = (
                        parse_datetime(
                            payload.get("fecha_cierre")
                        )
                        if payload.get("fecha_cierre")
                        else None
                    )


                    caja.monto_contado = (
                        payload.get(
                            "monto_contado"
                        )
                    )

                    caja.diferencia = (
                        payload.get(
                            "diferencia"
                        )
                    )

                    caja.motivo_cierre = (
                        payload.get(
                            "motivo_cierre"
                        )
                    )

                    caja.tipo_cierre = (
                        payload.get(
                            "tipo_cierre"
                        )
                    )

                    caja.cerrada_por = (
                        payload.get(
                            "cerrada_por"
                        )
                    )

                    caja.version = (
                        int(
                            payload.get(
                                "version",
                                caja.version
                            )
                        )
                    )

                    caja.sync_cursor = sync_cursor

                    caja.sync_status = "synced"

                    caja.updated_at = (
                        parse_datetime(
                            payload.get("updated_at")
                        )
                        if payload.get("updated_at")
                        else None
                    )

                    await db.flush()
                    
                    eventos_ws.append({
                        "tipo": "caja_cerrada",
                        "accion": "cerrar_caja",
                        "empresa_uuid": str(caja.empresa_uuid),
                        "caja_id": str(caja.id),
                        "usuario_id": str(caja.usuario_id),
                        "version": caja.version,
                        "sync_cursor": caja.sync_cursor
                    })
    
            elif item_type == "eliminar_caja":

                caja_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La caja no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(CajaConfig).where(
                        CajaConfig.id == caja_id,
                        CajaConfig.empresa_uuid == empresa_uuid
                    )
                )

                caja = q.scalar_one_or_none()

                if caja:

                    sync_cursor = (
                        await obtener_siguiente_cajas_config_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    caja.deleted_at = datetime.now(
                        timezone.utc
                    )

                    caja.sync_status = "synced"

                    caja.version += 1

                    caja.sync_cursor = sync_cursor

                    caja.updated_at = datetime.now(
                        timezone.utc
                    )

                    eventos_ws.append({
                        "tipo": "caja_actualizada",
                        "accion": "eliminado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "caja_id": str(
                            caja_id
                        ),
                        "version": caja.version
                    })

                    await db.commit()

                    await db.refresh(
                        caja
                    )
                    
            elif item_type == "crear_unidad_medida":

                unidad_id = UUID(payload["id"])

                q = await db.execute(
                    select(UnidadMedida).where(
                        UnidadMedida.id == unidad_id
                    )
                )

                unidad = q.scalar_one_or_none()

                if not unidad:

                    unidad = UnidadMedida(
                        id=unidad_id,
                        empresa_uuid=payload["empresa_uuid"],
                        nombre=payload["nombre"],
                        plural=payload["plural"],
                        permitir_decimal=payload.get(
                            "permitir_decimal",
                            False
                        ),
                        version=payload.get(
                            "version",
                            1
                        ),
                        sync_status="synced",
                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        )
                    )

                    db.add(unidad)

                    await db.flush()
                
            elif item_type == "crear_rol":

                rol_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El rol no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Rol).where(
                        Rol.id == rol_id,
                        Rol.empresa_uuid == empresa_uuid
                    )
                )

                rol = q.scalar_one_or_none()

                if not rol:

                    sync_cursor = (
                        await obtener_siguiente_roles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    rol = Rol(
                        id=rol_id,
                        empresa_uuid=empresa_uuid,
                        nombre=payload["nombre"],
                        descripcion=payload.get(
                            "descripcion"
                        ),
                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),
                        nivel=int(
                            payload.get(
                                "nivel",
                                1
                            )
                        ),
                        sync_status="synced",
                        sync_cursor=sync_cursor,
                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        ),
                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get("deleted_at")
                            else None
                        )
                    )

                    db.add(rol)

                    await db.flush()

                    eventos_ws.append({
                        "tipo": "rol_actualizado",
                        "accion": "crear_rol",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "rol_id": str(
                            rol_id
                        ),
                        "version": rol.version
                    })

                else:

                    sync_cursor = (
                        await obtener_siguiente_roles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    if rol.deleted_at is not None:

                        rol.nombre = payload["nombre"]

                        rol.descripcion = payload.get(
                            "descripcion"
                        )

                        rol.nivel = int(
                            payload.get(
                                "nivel",
                                rol.nivel
                            )
                        )

                        rol.deleted_at = None

                        rol.version = int(
                            payload.get(
                                "version",
                                rol.version + 1
                            )
                        )

                        rol.sync_status = "synced"

                        rol.sync_cursor = sync_cursor

                        if payload.get("updated_at"):
                            rol.updated_at = parse_datetime(
                                payload["updated_at"]
                            )

                        if payload.get("created_at"):
                            rol.created_at = parse_datetime(
                                payload["created_at"]
                            )

                        eventos_ws.append({
                            "tipo": "rol_actualizado",
                            "accion": "restaurar_rol",
                            "empresa_uuid": str(
                                empresa_uuid
                            ),
                            "rol_id": str(
                                rol_id
                            ),
                            "version": rol.version
                        })

                    else:

                        rol.nombre = payload["nombre"]

                        rol.descripcion = payload.get(
                            "descripcion"
                        )

                        rol.nivel = int(
                            payload.get(
                                "nivel",
                                rol.nivel
                            )
                        )

                        rol.version = int(
                            payload.get(
                                "version",
                                rol.version + 1
                            )
                        )

                        rol.sync_status = "synced"

                        rol.sync_cursor = sync_cursor

                        if payload.get("updated_at"):
                            rol.updated_at = parse_datetime(
                                payload["updated_at"]
                            )

                        eventos_ws.append({
                            "tipo": "rol_actualizado",
                            "accion": "actualizar_rol",
                            "empresa_uuid": str(
                                empresa_uuid
                            ),
                            "rol_id": str(
                                rol_id
                            ),
                            "version": rol.version
                        })

                await db.flush()
                

            elif item_type == "crear_rol_permiso":

                rol_id = UUID(
                    payload["rol_id"]
                )

                permiso_id = UUID(
                    payload["permiso_id"]
                )

                empresa_uuid = payload["empresa_uuid"]

                q = await db.execute(
                    select(RolPermiso).where(
                        RolPermiso.rol_id == rol_id,
                        RolPermiso.permiso_id == permiso_id
                    )
                )

                rol_permiso = q.scalar_one_or_none()

                if not rol_permiso:

                    sync_cursor = (
                        await obtener_siguiente_rol_permisos_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    rol_permiso = RolPermiso(
                        empresa_uuid=empresa_uuid,
                        rol_id=rol_id,
                        permiso_id=permiso_id,
                        sync_cursor=sync_cursor,
                        version=payload.get(
                            "version",
                            1
                        ),
                        sync_status="synced",
                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        ),
                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get("deleted_at")
                            else None
                        )
                    )

                    db.add(rol_permiso)

                    await db.flush()

                else:

                    if rol_permiso.deleted_at is not None:

                        sync_cursor = (
                            await obtener_siguiente_rol_permisos_cursor(
                                db,
                                empresa_uuid
                            )
                        )

                        rol_permiso.deleted_at = None

                        rol_permiso.sync_cursor = sync_cursor

                        rol_permiso.version = max(
                            int(
                                rol_permiso.version or 0
                            ) + 1,
                            int(
                                payload.get(
                                    "version",
                                    1
                                )
                            )
                        )

                        rol_permiso.sync_status = "synced"

                        if payload.get("updated_at"):
                            rol_permiso.updated_at = (
                                parse_datetime(
                                    payload["updated_at"]
                                )
                            )

                    await db.flush()
                    
            elif item_type == "actualizar_rol_nivel":

                rol_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El rol no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Rol).where(
                        Rol.id == rol_id,
                        Rol.empresa_uuid == empresa_uuid
                    )
                )

                rol = q.scalar_one_or_none()

                if rol:

                    sync_cursor = (
                        await obtener_siguiente_roles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    rol.nivel = int(
                        payload.get(
                            "nivel",
                            rol.nivel
                        )
                    )

                    rol.sync_status = payload.get(
                        "sync_status",
                        "synced"
                    )

                    rol.deleted_at = (
                        parse_datetime(
                            payload["deleted_at"]
                        )
                        if payload.get("deleted_at")
                        else None
                    )

                    rol.version = int(
                        payload.get(
                            "version",
                            rol.version + 1
                        )
                    )

                    rol.sync_cursor = sync_cursor

                    rol.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else None
                    )

                    eventos_ws.append({
                        "tipo": "rol_actualizado",
                        "accion": "nivel_actualizado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "rol_id": str(
                            rol_id
                        ),
                        "version": rol.version
                    })

                    await db.commit()

                    await db.refresh(
                        rol
                    )
              
            elif item_type == "crear_metodo_pago":

                q = await db.execute(
                    select(MetodoPago).where(
                        MetodoPago.id == UUID(payload["id"])
                    )
                )

                metodo_pago = q.scalar_one_or_none()

                if not metodo_pago:

                    sync_cursor = await obtener_siguiente_metodos_pago_cursor(
                        db,
                        payload["empresa_uuid"]
                    )

                    metodo_pago = MetodoPago(
                        id=UUID(payload["id"]),
                        empresa_uuid=payload["empresa_uuid"],
                        nombre=payload["nombre"],
                        activo=payload["activo"],
                        version=payload.get("version", 1),
                        sync_cursor=sync_cursor,
                        sync_status="synced",
                        created_at=(
                            parse_datetime(payload["created_at"])
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(payload["updated_at"])
                            if payload.get("updated_at")
                            else None
                        )
                    )

                    db.add(metodo_pago)

                    await db.flush()
              
            elif item_type == "eliminar_rol":

                rol_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El rol no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Rol).where(
                        Rol.id == rol_id,
                        Rol.empresa_uuid == empresa_uuid
                    )
                )

                rol = q.scalar_one_or_none()

                if rol:

                    sync_cursor = (
                        await obtener_siguiente_roles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    rol.deleted_at = (
                        parse_datetime(
                            payload["deleted_at"]
                        )
                        if payload.get("deleted_at")
                        else datetime.now(timezone.utc)
                    )

                    rol.sync_status = "deleted"

                    rol.version = int(
                        payload.get(
                            "version",
                            rol.version + 1
                        )
                    )

                    rol.sync_cursor = sync_cursor

                    rol.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else datetime.now(timezone.utc)
                    )

                    eventos_ws.append({
                        "tipo": "rol_actualizado",
                        "accion": "eliminar_rol",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "rol_id": str(
                            rol_id
                        ),
                        "version": rol.version
                    })

                    await db.flush()
                    
            elif item_type == "eliminar_rol_permiso":

                rol_id = UUID(
                    payload["rol_id"]
                )

                permiso_id = UUID(
                    payload["permiso_id"]
                )

                empresa_uuid = payload["empresa_uuid"]

                q = await db.execute(
                    select(RolPermiso).where(
                        RolPermiso.rol_id == rol_id,
                        RolPermiso.permiso_id == permiso_id,
                        RolPermiso.empresa_uuid == empresa_uuid
                    )
                )

                rol_permiso = q.scalar_one_or_none()

                if rol_permiso:

                    sync_cursor = (
                        await obtener_siguiente_rol_permisos_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    rol_permiso.deleted_at = (
                        parse_datetime(
                            payload["deleted_at"]
                        )
                        if payload.get("deleted_at")
                        else datetime.now(timezone.utc)
                    )

                    rol_permiso.sync_status = "deleted"

                    rol_permiso.sync_cursor = sync_cursor

                    rol_permiso.version = int(
                        payload.get(
                            "version",
                            rol_permiso.version + 1
                        )
                    )

                    rol_permiso.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else datetime.now(timezone.utc)
                    )

                    await db.flush()  
                
            elif item_type == "eliminar_usuario_rol":

                usuario_id = UUID(
                    payload["usuario_id"]
                )

                rol_id = UUID(
                    payload["rol_id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La relación usuario-rol no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(UsuarioRol).where(
                        UsuarioRol.usuario_id == usuario_id,
                        UsuarioRol.rol_id == rol_id,
                        UsuarioRol.empresa_uuid == empresa_uuid
                    )
                )

                usuario_rol = q.scalar_one_or_none()

                if usuario_rol:

                    sync_cursor = (
                        await obtener_siguiente_usuario_roles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    usuario_rol.deleted_at = (
                        parse_datetime(
                            payload["deleted_at"]
                        )
                        if payload.get("deleted_at")
                        else datetime.now(timezone.utc)
                    )

                    usuario_rol.sync_status = "deleted"

                    usuario_rol.version = int(
                        payload.get(
                            "version",
                            usuario_rol.version + 1
                        )
                    )

                    usuario_rol.sync_cursor = sync_cursor

                    usuario_rol.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else datetime.now(timezone.utc)
                    )

                    eventos_ws.append({
                        "tipo": "usuario_rol_actualizado",
                        "accion": "usuario_rol_eliminado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "usuario_id": str(
                            usuario_id
                        ),
                        "rol_id": str(
                            rol_id
                        ),
                        "version": usuario_rol.version,
                        "sync_cursor": usuario_rol.sync_cursor
                    })

                    await db.flush()
             
            elif item_type == "crear_producto":

                producto_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El producto no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Producto).where(
                        Producto.id == producto_id,
                        Producto.empresa_uuid == empresa_uuid
                    )
                )

                producto = q.scalar_one_or_none()

                if not producto:

                    sync_cursor = (
                        await obtener_siguiente_productos_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    producto = Producto(
                        id=producto_id,

                        empresa_uuid=empresa_uuid,

                        sync_cursor=sync_cursor,

                        codigo_barras=payload.get(
                            "codigo_barras"
                        ),

                        codigo_balanza=payload.get(
                            "codigo_balanza"
                        ),

                        codigo_interno=payload[
                            "codigo_interno"
                        ],

                        es_balanza=payload.get(
                            "es_balanza",
                            False
                        ),

                        nombre=payload[
                            "nombre"
                        ],

                        precio=payload.get(
                            "precio",
                            0
                        ),

                        
                        
                        costo=payload.get(
                            "costo",
                            0
                        ),
                        
                        margen=payload.get(
                                                    "margen",
                                                    0
                                                ),

                        stock=payload.get(
                            "stock",
                            0
                        ),

                        stock_minimo=payload.get(
                            "stock_minimo",
                            0
                        ),

                        itbis=payload.get(
                            "itbis",
                            0
                        ),

                        unidad_id=UUID(
                            payload["unidad_id"]
                        ),

                        activo=payload.get(
                            "activo",
                            True
                        ),

                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),

                        sync_status="synced",

                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),

                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        )
                    )

                    db.add(producto)

                    await db.flush()

                    eventos_ws.append({
                        "tipo": "producto_actualizado",
                        "accion": "crear",
                        "empresa_uuid": str(producto.empresa_uuid),
                        "producto_id": str(producto.id),
                        "version": producto.version,
                        "sync_cursor": producto.sync_cursor,

                        "producto": {
                            "id": str(producto.id),
                            "empresa_uuid": str(producto.empresa_uuid),

                            "codigo_barras": producto.codigo_barras,
                            "codigo_balanza": producto.codigo_balanza,
                            "codigo_interno": producto.codigo_interno,

                            "es_balanza": producto.es_balanza,
                            "nombre": producto.nombre,

                            "precio": float(producto.precio or 0),
                            "costo": float(producto.costo or 0),
                            "margen": float(producto.margen or 0),

                            "stock": float(producto.stock or 0),
                            "stock_minimo": float(producto.stock_minimo or 0),

                            "itbis": float(producto.itbis or 0),

                            "unidad_id": str(producto.unidad_id),
                            "activo": producto.activo,

                            "version": producto.version,
                            "sync_cursor": producto.sync_cursor,

                            "created_at": (
                                producto.created_at.isoformat()
                                if producto.created_at else None
                            ),

                            "updated_at": (
                                producto.updated_at.isoformat()
                                if producto.updated_at else None
                            )
                        }
                    })
                        
            
            elif item_type == "actualizar_cliente":

                cliente_id = payload["id"]

                q = await db.execute(
                    select(Cliente).where(
                        Cliente.id == cliente_id,
                        Cliente.empresa_uuid == payload.get("empresa_uuid")
                    )
                )

                cliente = q.scalar_one_or_none()

                if cliente:

                    incoming_version = payload.get("version", 1)

                    if incoming_version > cliente.version:

                        cliente.nombre = payload.get("nombre")
                        cliente.documento = payload.get("documento")
                        cliente.telefono = payload.get("telefono")
                        cliente.email = payload.get("email")
                        cliente.direccion = payload.get("direccion")
                        cliente.ciudad = payload.get("ciudad")
                        cliente.sector = payload.get("sector")
                        cliente.limite_credito = payload.get(
                            "limite_credito",
                            0
                        )

                        cliente.sync_status = payload.get(
                            "sync_status",
                            "synced"
                        )

                        cliente.deleted_at = payload.get(
                            "deleted_at"
                        )

                        cliente.version = incoming_version

                        cliente.updated_at = (
                            parse_datetime(
                                payload.get("updated_at")
                            )
                            if payload.get("updated_at")
                            else None
                        )

                        await db.commit()
                        await db.refresh(cliente)
                 
            elif item_type == "actualizar_producto":

                producto_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El producto no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Producto).where(
                        Producto.id == producto_id,
                        Producto.empresa_uuid == empresa_uuid
                    ).with_for_update()
                )

                producto = q.scalar_one_or_none()

                if producto:

                    stock_antes = Decimal(str(producto.stock or 0))
                    stock_minimo_antes = Decimal(
                        str(producto.stock_minimo or 0)
                    )
                    stock_despues = Decimal(
                        str(
                            payload.get("stock")
                            if payload.get("stock") is not None
                            else stock_antes
                        )
                    )

                    sync_cursor = (
                        await obtener_siguiente_productos_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    producto.codigo_barras = payload.get(
                        "codigo_barras"
                    )

                    producto.codigo_balanza = payload.get(
                        "codigo_balanza"
                    )

                    producto.codigo_interno = payload.get(
                        "codigo_interno",
                        producto.codigo_interno
                    )

                    producto.es_balanza = payload.get(
                        "es_balanza",
                        producto.es_balanza
                    )

                    producto.nombre = payload.get(
                        "nombre"
                    )

                    producto.precio = payload.get(
                        "precio",
                        0
                    )

                    producto.costo = payload.get(
                        "costo",
                        0
                    )

                    producto.stock = stock_despues

                    stock_minimo_nuevo = payload.get("stock_minimo", 0)
                    producto.stock_minimo = Decimal(
                        str(stock_minimo_nuevo)
                    )

                    producto.itbis = payload.get(
                        "itbis",
                        0
                    )

                    producto.activo = payload.get(
                        "activo",
                        True
                    )

                    producto.unidad_id = (
                        UUID(
                            payload["unidad_id"]
                        )
                        if payload.get("unidad_id")
                        else producto.unidad_id
                    )

                    producto.sync_status = payload.get(
                        "sync_status",
                        "synced"
                    )

                    producto.version = int(
                        payload.get(
                            "version",
                            producto.version + 1
                        )
                    )

                    producto.sync_cursor = sync_cursor

                    producto.deleted_at = (
                        parse_datetime(
                            payload["deleted_at"]
                        )
                        if payload.get("deleted_at")
                        else None
                    )

                    producto.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else None
                    )

                    if stock_despues < stock_antes:
                        alerta_stock = _registrar_alerta_stock(
                            db,
                            producto,
                            stock_antes,
                            stock_despues,
                            stock_minimo=stock_minimo_antes,
                        )
                        if alerta_stock:
                            alertas_stock.append(alerta_stock)
                    
                    eventos_ws.append({
                        "tipo": "producto_actualizado",
                        "accion": "actualizado",

                        "empresa_uuid": str(producto.empresa_uuid),
                        "producto_id": str(producto.id),

                        "codigo_barras": producto.codigo_barras,
                        "codigo_balanza": producto.codigo_balanza,
                        "codigo_interno": producto.codigo_interno,

                        "es_balanza": producto.es_balanza,
                        "nombre": producto.nombre,

                        "precio": float(producto.precio or 0),
                        "costo": float(producto.costo or 0),

                        "stock": float(producto.stock or 0),
                        "stock_minimo": float(producto.stock_minimo or 0),

                        "itbis": float(producto.itbis or 0),

                        "unidad_id": (
                            str(producto.unidad_id)
                            if producto.unidad_id
                            else None
                        ),

                        "activo": producto.activo,

                        "sync_status": producto.sync_status,

                        "deleted_at": (
                            producto.deleted_at.isoformat()
                            if producto.deleted_at
                            else None
                        ),

                        "version": producto.version,
                        "sync_cursor": producto.sync_cursor,

                        "updated_at": (
                            producto.updated_at.isoformat()
                            if producto.updated_at
                            else None
                        ),

                        "created_at": (
                            producto.created_at.isoformat()
                            if producto.created_at
                            else None
                        )
                    })


                    await db.commit()

                    await db.refresh(
                        producto
        ) 
                        
                        
                        
            elif item_type == "crear_cliente":

                cliente_id = UUID(payload["id"])

                q = await db.execute(
                    select(Cliente).where(
                        Cliente.id == cliente_id,
                        Cliente.empresa_uuid == payload["empresa_uuid"]
                    )
                )

                cliente = q.scalar_one_or_none()

                if not cliente:

                    siguiente_cursor = await obtener_siguiente_clientes_cursor(
                        db,
                        payload["empresa_uuid"]
                    )

                    cliente = Cliente(
                        id=cliente_id,
                        empresa_uuid=payload["empresa_uuid"],
                        codigo=payload.get("codigo"),
                        nombre=payload["nombre"],
                        telefono=payload.get("telefono"),
                        email=payload.get("email"),
                        direccion=payload.get("direccion"),
                        ciudad=payload.get("ciudad"),
                        sector=payload.get("sector"),
                        documento=payload.get("documento"),
                        limite_credito=payload.get("limite_credito", 0),
                        balance=payload.get("balance", 0),
                        estado_credito=payload.get("estado_credito", "al_dia"),
                        activo=payload.get("activo", True),
                        version=payload.get("version", 1),
                        sync_cursor=siguiente_cursor,
                        sync_status="synced",
                        created_at=(
                            parse_datetime(payload["created_at"])
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(payload["updated_at"])
                            if payload.get("updated_at")
                            else None
                        ),
                        deleted_at=(
                            parse_datetime(payload["deleted_at"])
                            if payload.get("deleted_at")
                            else None
                        )
                    )

                    db.add(cliente)

                    await db.flush()
                    
                    
            elif item_type == "eliminar_cliente":

                cliente_id = UUID(payload["id"])

                q = await db.execute(
                    select(Cliente).where(
                        Cliente.id == cliente_id,
                        Cliente.empresa_uuid == payload["empresa_uuid"]
                    )
                )

                cliente = q.scalar_one_or_none()

                if cliente:

                    siguiente_cursor = await obtener_siguiente_clientes_cursor(
                        db,
                        payload["empresa_uuid"]
                    )

                    ahora = datetime.now(timezone.utc)

                    cliente.deleted_at = ahora
                    cliente.activo = False
                    cliente.sync_status = "synced"
                    cliente.version += 1
                    cliente.sync_cursor = siguiente_cursor
                    cliente.updated_at = ahora

                    await db.flush()
        
            elif item_type == "eliminar_producto":

                producto_id = payload["id"]

                q = await db.execute(
                    select(Producto).where(
                        Producto.id == producto_id,
                        Producto.empresa_uuid == payload["empresa_uuid"]
                    )
                )

                producto = q.scalar_one_or_none()

                if producto:

                    siguiente_cursor = await obtener_siguiente_productos_cursor(
                        db,
                        payload["empresa_uuid"]
                    )

                    ahora = datetime.now(timezone.utc)

                    producto.deleted_at = ahora
                    producto.activo = False
                    producto.sync_status = "synced"
                    producto.version += 1
                    producto.sync_cursor = siguiente_cursor
                    producto.updated_at = ahora
                    
                    eventos_ws.append({
                        "tipo": "producto_actualizado",
                        "accion": "eliminar_producto",
                        "empresa_uuid": str(payload["empresa_uuid"]),
                        "producto_id": str(producto.id),
                        "version": producto.version
                    })

                    await db.flush()
            
            elif item_type == "crear_suplidor":

                suplidor_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El suplidor no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Suplidor).where(
                        Suplidor.id == suplidor_id,
                        Suplidor.empresa_uuid == empresa_uuid
                    )
                )

                suplidor = q.scalar_one_or_none()

                if not suplidor:

                    sync_cursor = (
                        await obtener_siguiente_suplidores_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    suplidor = Suplidor(
                        id=suplidor_id,
                        empresa_uuid=empresa_uuid,
                        numero_suplidor=int(
                            payload["numero_suplidor"]
                        ),
                        nombre=payload["nombre"],
                        rnc=payload.get("rnc"),
                        contacto=payload.get("contacto"),
                        correo=payload.get("correo"),
                        telefono=payload.get("telefono"),
                        direccion=payload.get("direccion"),
                        activo=payload.get(
                            "activo",
                            True
                        ),
                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        ),
                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get("deleted_at")
                            else None
                        ),
                        sync_status="synced",
                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),
                        sync_cursor=sync_cursor
                    )

                    db.add(
                        suplidor
                    )

                    await db.flush()
              
            elif item_type == "actualizar_suplidor":

                suplidor_id = payload["id"]

                q = await db.execute(
                    select(Suplidor).where(
                        Suplidor.id == suplidor_id,
                        Suplidor.empresa_uuid == payload.get("empresa_uuid")
                    )
                )

                suplidor = q.scalar_one_or_none()

                if suplidor:

                    incoming_version = payload.get("version", 1)

                    if incoming_version > suplidor.version:

                        suplidor.nombre = payload.get("nombre")
                        suplidor.rnc = payload.get("rnc")
                        suplidor.contacto = payload.get("contacto")
                        suplidor.correo = payload.get("correo")
                        suplidor.telefono = payload.get("telefono")
                        suplidor.direccion = payload.get("direccion")

                        suplidor.activo = payload.get(
                            "activo",
                            True
                        )

                        suplidor.sync_status = payload.get(
                            "sync_status",
                            "synced"
                        )

                        suplidor.deleted_at = payload.get(
                            "deleted_at"
                        )

                        suplidor.version = incoming_version

                        suplidor.updated_at = (
                            parse_datetime(
                                payload.get("updated_at")
                            )
                            if payload.get("updated_at")
                            else None
                        )

                        await db.commit()
                        await db.refresh(suplidor)
                    
            elif item_type == "eliminar_suplidor":

                suplidor_id = UUID(payload["id"])

                q = await db.execute(
                    select(Suplidor).where(
                        Suplidor.id == suplidor_id,
                        Suplidor.empresa_uuid == payload["empresa_uuid"]
                    )
                )

                suplidor = q.scalar_one_or_none()

                if suplidor:

                    suplidor.deleted_at = (
                        parse_datetime(payload.get("deleted_at"))
                        if payload.get("deleted_at")
                        else datetime.now(timezone.utc)
                    )

                    suplidor.activo = False
                    suplidor.sync_status = "synced"

                    incoming_version = payload.get(
                        "version",
                        suplidor.version + 1
                    )

                    if incoming_version > suplidor.version:
                        suplidor.version = incoming_version

                    suplidor.updated_at = (
                        parse_datetime(payload.get("updated_at"))
                        if payload.get("updated_at")
                        else datetime.now(timezone.utc)
                    )

                    await db.flush()
                    
            elif item_type == "crear_compra":

                compra_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La compra no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Compra).where(
                        Compra.id == compra_id,
                        Compra.empresa_uuid == empresa_uuid
                    )
                )

                compra = q.scalar_one_or_none()

                if not compra:

                    sync_cursor = (
                        await obtener_siguiente_compras_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    compra = Compra(
                        id=compra_id,
                        empresa_uuid=empresa_uuid,
                        numero_compra=int(
                            payload["numero_compra"]
                        ),
                        suplidor_id=UUID(
                            payload["suplidor_id"]
                        ),
                        usuario_id=(
                            UUID(payload["usuario_id"])
                            if payload.get("usuario_id")
                            else None
                        ),
                        numero_factura=payload.get(
                            "numero_factura"
                        ),
                        subtotal=payload.get(
                            "subtotal",
                            0
                        ),
                        descuento=payload.get(
                            "descuento",
                            0
                        ),
                        itbis=payload.get(
                            "itbis",
                            0
                        ),
                        total=payload.get(
                            "total",
                            0
                        ),
                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        ),
                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get("deleted_at")
                            else None
                        ),
                        sync_status="synced",
                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),
                        sync_cursor=sync_cursor
                    )

                    db.add(
                        compra
                    )

                    await db.flush()

                    for detalle in payload.get(
                        "detalles",
                        []
                    ):

                        detalle_id = UUID(
                            detalle["id"]
                        )

                        q_detalle = await db.execute(
                            select(CompraDetalle).where(
                                CompraDetalle.id == detalle_id,
                                CompraDetalle.empresa_uuid == empresa_uuid
                            )
                        )

                        compra_detalle = (
                            q_detalle.scalar_one_or_none()
                        )

                        if not compra_detalle:

                            detalle_sync_cursor = (
                                await obtener_siguiente_compra_detalles_cursor(
                                    db,
                                    empresa_uuid
                                )
                            )

                            compra_detalle = CompraDetalle(
                                id=detalle_id,
                                empresa_uuid=empresa_uuid,
                                compra_id=compra_id,
                                producto_id=UUID(
                                    detalle["producto_id"]
                                ),
                                cantidad=detalle.get(
                                    "cantidad",
                                    0
                                ),
                                costo_unitario=detalle.get(
                                    "costo_unitario",
                                    0
                                ),
                                subtotal=detalle.get(
                                    "subtotal",
                                    0
                                ),
                                created_at=(
                                    parse_datetime(
                                        detalle["created_at"]
                                    )
                                    if detalle.get("created_at")
                                    else None
                                ),
                                updated_at=(
                                    parse_datetime(
                                        detalle["updated_at"]
                                    )
                                    if detalle.get("updated_at")
                                    else None
                                ),
                                sync_status="synced",
                                version=int(
                                    detalle.get(
                                        "version",
                                        1
                                    )
                                ),
                                sync_cursor=detalle_sync_cursor
                            )

                            db.add(
                                compra_detalle
                            )

                            await db.flush() 
                            
                        producto_id = UUID(detalle["producto_id"])

                        q_producto = await db.execute(
                            select(Producto).where(
                                Producto.id == producto_id,
                                Producto.empresa_uuid == empresa_uuid
                            )
                        )

                        producto = q_producto.scalar_one_or_none()

                        if producto:
                            sync_cursor = await obtener_siguiente_productos_cursor(
                                db,
                                empresa_uuid
                            )

                            producto.costo = detalle.get(
                                "costo_unitario",
                                producto.costo
                            )

                            producto.precio = detalle.get(
                                "precio_venta",
                                producto.precio
                            )

                            producto.margen = detalle.get(
                                "margen",
                                producto.margen
                            )

                            producto.version = (producto.version or 1) + 1
                            producto.sync_cursor = sync_cursor
                            producto.sync_status = "synced"
                            producto.updated_at = datetime.now(timezone.utc)

                            eventos_ws.append({
                                "tipo": "producto_actualizado",
                                "accion": "actualizado",
                                "empresa_uuid": str(empresa_uuid),
                                "producto_id": str(producto_id),
                                "version": producto.version
                            }) 
                            
                await db.commit()   
                if compra:
                    await db.refresh(compra)
                 
            
            elif item_type == "pago_actualizar":

                pago_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El método de pago no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(MetodoPago).where(
                        MetodoPago.id == pago_id,
                        MetodoPago.empresa_uuid == empresa_uuid
                    )
                )

                metodo_pago = q.scalar_one_or_none()

                if metodo_pago:

                    sync_cursor = (
                        await obtener_siguiente_metodos_pago_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    metodo_pago.nombre = payload.get(
                        "nombre",
                        metodo_pago.nombre
                    )

                    metodo_pago.activo = payload.get(
                        "activo",
                        metodo_pago.activo
                    )

                    metodo_pago.sync_status = payload.get(
                        "sync_status",
                        "synced"
                    )

                    metodo_pago.version = int(
                        payload.get(
                            "version",
                            metodo_pago.version + 1
                        )
                    )

                    metodo_pago.sync_cursor = sync_cursor

                    metodo_pago.updated_at = (
                        parse_datetime(
                            payload["updated_at"]
                        )
                        if payload.get("updated_at")
                        else None
                    )

                    eventos_ws.append({
                        "tipo": "pago_actualizado",
                        "accion": "actualizado",
                        "empresa_uuid": str(
                            empresa_uuid
                        ),
                        "pago_id": str(
                            pago_id
                        ),
                        "version": metodo_pago.version
                    })

                    await db.commit()

                    await db.refresh(
                        metodo_pago
                    )
                    
            elif item_type == "crear_devolucion":

                devolucion_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La devolución no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Devolucion).where(
                        Devolucion.id == devolucion_id,
                        Devolucion.empresa_uuid == empresa_uuid
                    )
                )

                devolucion_exists = (
                    q.scalar_one_or_none()
                )

                if not devolucion_exists:

                    sync_cursor = (
                        await obtener_siguiente_devoluciones_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    devolucion = Devolucion(
                        id=devolucion_id,

                        empresa_uuid=empresa_uuid,

                        venta_id=UUID(
                            payload["venta_id"]
                        ),

                        cliente_id=(
                            UUID(payload["cliente_id"])
                            if payload.get("cliente_id")
                            else None
                        ),

                        caja = UUID(payload["caja"]),

                        ncf=payload.get(
                            "ncf"
                        ),

                        ncf_modificado=payload.get(
                            "ncf_modificado"
                        ),

                        fecha=(
                            parse_datetime(
                                payload["fecha"]
                            )
                            if payload.get("fecha")
                            else None
                        ),

                        tipo=payload.get(
                            "tipo",
                            "parcial"
                        ),

                        subtotal=Decimal(
                            str(
                                payload.get(
                                    "subtotal",
                                    0
                                )
                            )
                        ),

                        itbis=Decimal(
                            str(
                                payload.get(
                                    "itbis",
                                    0
                                )
                            )
                        ),

                        total=Decimal(
                            str(
                                payload.get(
                                    "total",
                                    0
                                )
                            )
                        ),

                        motivo=payload.get(
                            "motivo"
                        ),

                        estado=payload.get(
                            "estado",
                            "completada"
                        ),

                        usuario_id=(
                            UUID(payload["usuario_id"])
                            if payload.get("usuario_id")
                            else None
                        ),

                        sync_status="synced",

                        deleted_at=(
                            parse_datetime(
                                payload["deleted_at"]
                            )
                            if payload.get("deleted_at")
                            else None
                        ),

                        created_at=(
                            parse_datetime(
                                payload["created_at"]
                            )
                            if payload.get("created_at")
                            else None
                        ),

                        updated_at=(
                            parse_datetime(
                                payload["updated_at"]
                            )
                            if payload.get("updated_at")
                            else None
                        ),

                        sync_cursor=sync_cursor
                    )

                    db.add(
                        devolucion
                    )

                    await db.flush()

                    detalles = payload.get(
                        "detalles",
                        []
                    )

                    for detalle_data in detalles:

                        detalle_id = UUID(
                            detalle_data["id"]
                        )

                        q_detalle = await db.execute(
                            select(DevolucionDetalle).where(
                                DevolucionDetalle.id == detalle_id,
                                DevolucionDetalle.empresa_uuid == empresa_uuid
                            )
                        )

                        detalle_exists = (
                            q_detalle.scalar_one_or_none()
                        )

                        if detalle_exists:
                            continue

                        detalle_cursor = (
                            await obtener_siguiente_devolucion_detalle_cursor(
                                db,
                                empresa_uuid
                            )
                        )

                        detalle = DevolucionDetalle(
                            id=detalle_id,

                            empresa_uuid=empresa_uuid,

                            devolucion_id=devolucion_id,

                            venta_detalle_id=UUID(
                                detalle_data[
                                    "venta_detalle_id"
                                ]
                            ),

                            producto_id=UUID(
                                detalle_data[
                                    "producto_id"
                                ]
                            ),

                            cantidad=Decimal(
                                str(
                                    detalle_data.get(
                                        "cantidad",
                                        0
                                    )
                                )
                            ),

                            precio_unitario=Decimal(
                                str(
                                    detalle_data.get(
                                        "precio_unitario",
                                        0
                                    )
                                )
                            ),

                            subtotal=Decimal(
                                str(
                                    detalle_data.get(
                                        "subtotal",
                                        0
                                    )
                                )
                            ),

                            itbis=Decimal(
                                str(
                                    detalle_data.get(
                                        "itbis",
                                        0
                                    )
                                )
                            ),

                            total=Decimal(
                                str(
                                    detalle_data.get(
                                        "total",
                                        0
                                    )
                                )
                            ),

                            sync_status="synced",

                            sync_cursor=detalle_cursor,

                            deleted_at=(
                                parse_datetime(
                                    detalle_data[
                                        "deleted_at"
                                    ]
                                )
                                if detalle_data.get(
                                    "deleted_at"
                                )
                                else None
                            ),

                            created_at=(
                                parse_datetime(
                                    detalle_data[
                                        "created_at"
                                    ]
                                )
                                if detalle_data.get(
                                    "created_at"
                                )
                                else (
                                    parse_datetime(
                                        detalle_data[
                                            "created_at"
                                        ]
                                    )
                                    if detalle_data.get(
                                        "created_at"
                                    )
                                    else None
                                )
                            ),

                            updated_at=(
                                parse_datetime(
                                    detalle_data[
                                        "updated_at"
                                    ]
                                )
                                if detalle_data.get(
                                    "updated_at"
                                )
                                else (
                                    parse_datetime(
                                        detalle_data[
                                            "updated_at"
                                        ]
                                    )
                                    if detalle_data.get(
                                        "updated_at"
                                    )
                                    else None
                                )
                            )
                        )

                        db.add(
                            detalle
                        )
                        
            elif item_type == "crear_cotizacion":
                cotizacion_uuid = UUID(payload["id"])
                empresa_uuid = payload.get("empresa_uuid")

                if not empresa_uuid:
                    raise ValueError(
                        "La cotización no contiene empresa_uuid"
                    )

                empresa_uuid = str(empresa_uuid)

                q = await db.execute(
                    select(Cotizacion).where(
                        Cotizacion.id == cotizacion_uuid,
                        Cotizacion.empresa_uuid == empresa_uuid
                    )
                )

                cotizacion = q.scalar_one_or_none()

                if not cotizacion:
                    sync_cursor = (
                        await obtener_siguiente_cotizaciones_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    cotizacion = Cotizacion(
                        id=cotizacion_uuid,
                        empresa_uuid=empresa_uuid,

                        cliente_id=(
                            UUID(payload["cliente_id"])
                            if payload.get("cliente_id")
                            else None
                        ),

                        usuario_id=(
                            UUID(payload["usuario_id"])
                            if payload.get("usuario_id")
                            else None
                        ),

                        fecha=(
                            parse_datetime(payload["fecha"])
                            if payload.get("fecha")
                            else None
                        ),

                        fecha_vencimiento=(
                            parse_datetime(payload["fecha_vencimiento"])
                            if payload.get("fecha_vencimiento")
                            else None
                        ),

                        estado=payload.get("estado", "borrador"),
                        subtotal=payload.get("subtotal", 0),
                        descuento=payload.get("descuento", 0),
                        impuesto=payload.get("impuesto", 0),
                        total=payload.get("total", 0),
                        observaciones=payload.get("observaciones"),
                        condiciones=payload.get("condiciones"),

                        venta_id=(
                            UUID(payload["venta_id"])
                            if payload.get("venta_id")
                            else None
                        ),

                        sync_status=payload.get("sync_status", "synced"),
                        version=int(payload.get("version", 1)),
                        sync_cursor=sync_cursor,

                        deleted_at=(
                            parse_datetime(payload["deleted_at"])
                            if payload.get("deleted_at")
                            else None
                        ),

                        created_at=(
                            parse_datetime(payload["created_at"])
                            if payload.get("created_at")
                            else None
                        ),

                        updated_at=(
                            parse_datetime(payload["updated_at"])
                            if payload.get("updated_at")
                            else None
                        )
                    )

                    db.add(cotizacion)
                    await db.flush()

                for indice, detalle_payload in enumerate(
                    payload.get("productos", [])
                ):
                    detalle_id = detalle_payload.get("detalle_id")

                    if detalle_id:
                        detalle_uuid = UUID(detalle_id)
                    else:
                        from uuid import uuid5

                        detalle_uuid = uuid5(
                            cotizacion_uuid,
                            f"detalle:{indice}"
                        )

                    q_detalle = await db.execute(
                        select(CotizacionDetalle).where(
                            CotizacionDetalle.id == detalle_uuid
                        )
                    )

                    detalle_exists = q_detalle.scalar_one_or_none()

                    if detalle_exists:
                        continue

                    sync_cursor_detalle = (
                        await obtener_siguiente_cotizacion_detalles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    detalle = CotizacionDetalle(
                        id=detalle_uuid,
                        cotizacion_id=cotizacion_uuid,
                        empresa_uuid=empresa_uuid,

                        producto_id=(
                            UUID(detalle_payload["producto_id"])
                            if detalle_payload.get("producto_id")
                            else UUID(detalle_payload["id"])
                            if detalle_payload.get("id")
                            else None
                        ),

                        descripcion=detalle_payload.get(
                            "descripcion",
                            detalle_payload.get("nombre", "")
                        ),

                        cantidad=detalle_payload.get("cantidad", 1),
                        precio=detalle_payload.get("precio", 0),
                        descuento=detalle_payload.get("descuento", 0),
                        impuesto=detalle_payload.get(
                            "impuesto",
                            detalle_payload.get("itbis", 0)
                        ),
                        total=detalle_payload.get("total", 0),

                        sync_status=detalle_payload.get(
                            "sync_status",
                            "synced"
                        ),

                        version=int(detalle_payload.get("version", 1)),

                        deleted_at=(
                            parse_datetime(detalle_payload["deleted_at"])
                            if detalle_payload.get("deleted_at")
                            else None
                        ),

                        created_at=(
                            parse_datetime(detalle_payload["created_at"])
                            if detalle_payload.get("created_at")
                            else None
                        ),

                        updated_at=(
                            parse_datetime(detalle_payload["updated_at"])
                            if detalle_payload.get("updated_at")
                            else None
                        ),

                        sync_cursor=sync_cursor_detalle
                    )

                    db.add(detalle)
            
            
            elif item_type == "actualizar_cotizacion":
                cotizacion_id = UUID(payload["id"])

                empresa_uuid = payload.get("empresa_uuid")

                if not empresa_uuid:
                    raise ValueError(
                        "La cotización no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(Cotizacion).where(
                        Cotizacion.id == cotizacion_id,
                        Cotizacion.empresa_uuid == empresa_uuid
                    ).with_for_update()
                )

                cotizacion = q.scalar_one_or_none()

                if not cotizacion:
                    raise ValueError(
                        "No existe la cotización que se desea actualizar"
                    )

                sync_cursor = (
                    await obtener_siguiente_cotizaciones_cursor(
                        db,
                        empresa_uuid
                    )
                )

                cotizacion.cliente_id = (
                    UUID(payload["cliente_id"])
                    if payload.get("cliente_id")
                    else None
                )

                cotizacion.usuario_id = (
                    UUID(payload["usuario_id"])
                    if payload.get("usuario_id")
                    else None
                )

                cotizacion.modificado_por = (
                    UUID(payload["modificado_por"])
                    if payload.get("modificado_por")
                    else None
                )

                cotizacion.fecha = (
                    parse_datetime(payload["fecha"])
                    if payload.get("fecha")
                    else None
                )

                cotizacion.fecha_vencimiento = (
                    parse_datetime(payload["fecha_vencimiento"])
                    if payload.get("fecha_vencimiento")
                    else None
                )

                cotizacion.estado = payload.get(
                    "estado",
                    cotizacion.estado
                )

                cotizacion.subtotal = payload.get(
                    "subtotal",
                    cotizacion.subtotal
                )

                cotizacion.descuento = payload.get(
                    "descuento",
                    cotizacion.descuento
                )

                cotizacion.impuesto = payload.get(
                    "impuesto",
                    cotizacion.impuesto
                )

                cotizacion.total = payload.get(
                    "total",
                    cotizacion.total
                )

                cotizacion.observaciones = payload.get(
                    "observaciones"
                )

                cotizacion.condiciones = payload.get(
                    "condiciones"
                )

                cotizacion.venta_id = (
                    UUID(payload["venta_id"])
                    if payload.get("venta_id")
                    else None
                )

                cotizacion.updated_at = (
                    parse_datetime(payload["updated_at"])
                    if payload.get("updated_at")
                    else datetime.now(timezone.utc)
                )

                cotizacion.deleted_at = (
                    parse_datetime(payload["deleted_at"])
                    if payload.get("deleted_at")
                    else None
                )

                cotizacion.sync_status = "synced"

                cotizacion.version = int(
                    payload.get(
                        "version",
                        (cotizacion.version or 1) + 1
                    )
                )

                cotizacion.sync_cursor = sync_cursor

                await db.flush()

                detalles_recibidos = payload.get(
                    "detalles_cambios",
                    payload.get("detalles", [])
                )

                for cambio in detalles_recibidos:
                    detalle = cambio.get("detalle", cambio)
                    accion = cambio.get("accion", "actualizado")

                    if not detalle.get("id"):
                        raise ValueError(
                            "Se recibió un detalle sin identificador"
                        )

                    detalle_id = UUID(detalle["id"])

                    detalle_empresa_uuid = detalle.get(
                        "empresa_uuid",
                        empresa_uuid
                    )

                    if str(detalle_empresa_uuid) != str(empresa_uuid):
                        raise ValueError(
                            "El detalle pertenece a otra empresa"
                        )

                    detalle_cotizacion_id = (
                        UUID(detalle["cotizacion_id"])
                        if detalle.get("cotizacion_id")
                        else cotizacion_id
                    )

                    if detalle_cotizacion_id != cotizacion_id:
                        raise ValueError(
                            "El detalle no pertenece a la cotización indicada"
                        )

                    q_detalle = await db.execute(
                        select(CotizacionDetalle).where(
                            CotizacionDetalle.id == detalle_id,
                            CotizacionDetalle.empresa_uuid == empresa_uuid
                        ).with_for_update()
                    )

                    cotizacion_detalle = q_detalle.scalar_one_or_none()

                    if cotizacion_detalle:
                        if cotizacion_detalle.cotizacion_id != cotizacion_id:
                            raise ValueError(
                                "El detalle ya pertenece a otra cotización"
                            )

                    detalle_sync_cursor = (
                        await obtener_siguiente_cotizacion_detalles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    producto_id = (
                        UUID(detalle["producto_id"])
                        if detalle.get("producto_id")
                        else None
                    )

                    if accion == "eliminado":
                        deleted_at = (
                            parse_datetime(detalle["deleted_at"])
                            if detalle.get("deleted_at")
                            else datetime.now(timezone.utc)
                        )
                    elif accion == "restaurado":
                        deleted_at = None
                    else:
                        deleted_at = (
                            parse_datetime(detalle["deleted_at"])
                            if detalle.get("deleted_at")
                            else None
                        )

                    updated_at = (
                        parse_datetime(detalle["updated_at"])
                        if detalle.get("updated_at")
                        else datetime.now(timezone.utc)
                    )

                    created_at = (
                        parse_datetime(detalle["created_at"])
                        if detalle.get("created_at")
                        else datetime.now(timezone.utc)
                    )

                    version_recibida = int(
                        detalle.get("version", 1)
                    )

                    if cotizacion_detalle:
                        cotizacion_detalle.producto_id = producto_id

                        cotizacion_detalle.descripcion = detalle.get(
                            "descripcion",
                            cotizacion_detalle.descripcion
                        )

                        cotizacion_detalle.cantidad = detalle.get(
                            "cantidad",
                            cotizacion_detalle.cantidad
                        )

                        cotizacion_detalle.precio = detalle.get(
                            "precio",
                            cotizacion_detalle.precio
                        )

                        cotizacion_detalle.descuento = detalle.get(
                            "descuento",
                            cotizacion_detalle.descuento
                        )

                        cotizacion_detalle.impuesto = detalle.get(
                            "impuesto",
                            cotizacion_detalle.impuesto
                        )

                        cotizacion_detalle.total = detalle.get(
                            "total",
                            cotizacion_detalle.total
                        )

                        cotizacion_detalle.deleted_at = deleted_at
                        cotizacion_detalle.updated_at = updated_at
                        cotizacion_detalle.sync_status = "synced"

                        cotizacion_detalle.version = max(
                            cotizacion_detalle.version or 1,
                            version_recibida
                        )

                        cotizacion_detalle.sync_cursor = detalle_sync_cursor

                    else:
                        cotizacion_detalle = CotizacionDetalle(
                            id=detalle_id,
                            empresa_uuid=empresa_uuid,
                            cotizacion_id=cotizacion_id,
                            producto_id=producto_id,
                            descripcion=detalle.get("descripcion", ""),
                            cantidad=detalle.get("cantidad", 0),
                            precio=detalle.get("precio", 0),
                            descuento=detalle.get("descuento", 0),
                            impuesto=detalle.get("impuesto", 0),
                            total=detalle.get("total", 0),
                            created_at=created_at,
                            updated_at=updated_at,
                            deleted_at=deleted_at,
                            sync_status="synced",
                            version=version_recibida,
                            sync_cursor=detalle_sync_cursor
                        )

                        db.add(cotizacion_detalle)

                    await db.flush()

                    print(
                        "COTIZACION DETALLE SINCRONIZADO:",
                        {
                            "id": str(detalle_id),
                            "cotizacion_id": str(cotizacion_id),
                            "accion": accion,
                            "version": cotizacion_detalle.version,
                            "sync_cursor": cotizacion_detalle.sync_cursor,
                            "deleted_at": (
                                cotizacion_detalle.deleted_at.isoformat()
                                if cotizacion_detalle.deleted_at
                                else None
                            )
                        }
                    )

                await db.flush()

                print(
                    "COTIZACION ACTUALIZADA:",
                    {
                        "id": str(cotizacion_id),
                        "empresa_uuid": str(empresa_uuid),
                        "version": cotizacion.version,
                        "sync_cursor": cotizacion.sync_cursor,
                        "detalles_procesados": len(detalles_recibidos)
                    }
                )


            elif item_type == "crear_descuento":

                
                descuento_id = UUID(str(payload["id"]))

                empresa_uuid = payload.get("empresa_uuid")

                if not empresa_uuid:
                    raise ValueError(
                        "El descuento no contiene empresa_uuid"
                    )

                empresa_uuid = str(empresa_uuid)

                tipos_validos = {
                    "porcentaje",
                    "monto_fijo"
                }

                aplicar_a_validos = {
                    "venta",
                    "productos"
                }

                tipos_condicion_validos = {
                    "cantidad",
                    "cantidad_productos_diferentes",
                    "importe",
                    "cliente",
                    "forma_pago",
                    "dia_semana",
                    "horario"
                }

                operadores_validos = {
                    "minimo",
                    "maximo",
                    "exacto",
                    "rango",
                    "igual"
                }

                tipo = payload.get("tipo")
                aplicar_a = payload.get("aplicar_a")
                valor = Decimal(str(payload.get("valor", 0)))

                if tipo not in tipos_validos:
                    raise ValueError(
                        "El tipo de descuento no es válido"
                    )

                if valor <= 0:
                    raise ValueError(
                        "El valor del descuento debe ser mayor que cero"
                    )

                if tipo == "porcentaje" and valor > 100:
                    raise ValueError(
                        "El porcentaje no puede superar el 100"
                    )

                if aplicar_a not in aplicar_a_validos:
                    raise ValueError(
                        "El destino del descuento no es válido"
                    )

                productos = payload.get("productos") or []
                clientes = payload.get("clientes") or []
                condiciones = payload.get("condiciones") or []
                dias = payload.get("dias") or []

                usar_condiciones = bool(
                    payload.get("usar_condiciones", False)
                )

                if aplicar_a == "productos" and not productos:
                    raise ValueError(
                        "El descuento requiere al menos un producto"
                    )

                if usar_condiciones and not condiciones:
                    raise ValueError(
                        "El descuento requiere al menos una condición"
                    )

                operador_condiciones = payload.get(
                    "operador_condiciones",
                    "AND"
                )

                if operador_condiciones not in {"AND", "OR"}:
                    raise ValueError(
                        "El operador de condiciones no es válido"
                    )

                usar_producto_beneficiario = bool(
                    payload.get(
                        "usar_producto_beneficiario",
                        False
                    )
                )

                beneficiario_tipo = (
                    payload.get("beneficiario_tipo")
                    if usar_producto_beneficiario
                    else None
                )

                beneficiario_valor = (
                    payload.get("beneficiario_valor")
                    if usar_producto_beneficiario
                    else None
                )

                if usar_producto_beneficiario:
                    if beneficiario_tipo not in {
                        "menor_precio",
                        "mayor_precio"
                    }:
                        raise ValueError(
                            "El tipo de producto beneficiario no es válido"
                        )

                dias_validados = []

                for dia_data in dias:
                    if not isinstance(dia_data, dict):
                        raise ValueError(
                            "Cada día debe incluir su id y su número de día"
                        )

                    if not dia_data.get("id"):
                        raise ValueError(
                            "Un día del descuento no contiene su id local"
                        )

                    dia_id = UUID(str(dia_data["id"]))
                    dia_numero = int(dia_data["dia"])

                    if dia_numero < 0 or dia_numero > 6:
                        raise ValueError(
                            "Los días de la semana deben estar entre 0 y 6"
                        )

                    dias_validados.append({
                        **dia_data,
                        "id": dia_id,
                        "dia": dia_numero
                    })

                if len({
                    item["dia"]
                    for item in dias_validados
                }) != len(dias_validados):
                    raise ValueError(
                        "No se permiten días duplicados"
                    )

                for condicion_data in condiciones:

                    if not condicion_data.get("id"):
                        raise ValueError(
                            "Una condición no contiene su id local"
                        )

                    UUID(str(condicion_data["id"]))

                    if condicion_data.get("tipo") not in tipos_condicion_validos:
                        raise ValueError(
                            "Una condición del descuento no es válida"
                        )

                    if condicion_data.get("operador") not in operadores_validos:
                        raise ValueError(
                            "El operador de una condición no es válido"
                        )

                for producto_data in productos:
                    if not producto_data.get("id"):
                        raise ValueError(
                            "Una relación de producto no contiene su id local"
                        )

                    if not producto_data.get("producto_id"):
                        raise ValueError(
                            "Una relación de producto no contiene producto_id"
                        )

                    UUID(str(producto_data["id"]))
                    UUID(str(producto_data["producto_id"]))

                for cliente_data in clientes:
                    if not cliente_data.get("id"):
                        raise ValueError(
                            "Una relación de cliente no contiene su id local"
                        )

                    if not cliente_data.get("cliente_id"):
                        raise ValueError(
                            "Una relación de cliente no contiene cliente_id"
                        )

                    UUID(str(cliente_data["id"]))
                    UUID(str(cliente_data["cliente_id"]))

                resultado = await db.execute(
                    select(Descuento).where(
                        Descuento.id == descuento_id,
                        Descuento.empresa_uuid == empresa_uuid
                    )
                )

                descuento_existente = resultado.scalar_one_or_none()

                if descuento_existente is None:

                    sync_cursor = await obtener_siguiente_descuentos_cursor(
                        db,
                        empresa_uuid
                    )

                    descuento_kwargs = {
                        "id": descuento_id,
                        "empresa_uuid": empresa_uuid,
                        "nombre": payload["nombre"],
                        "tipo": tipo,
                        "valor": valor,
                        "aplicar_a": aplicar_a,
                        "usar_condiciones": usar_condiciones,
                        "operador_condiciones": operador_condiciones,
                        "fecha_inicio": (
                            parse_datetime(payload["fecha_inicio"])
                            if payload.get("fecha_inicio")
                            else None
                        ),
                        "fecha_fin": (
                            parse_datetime(payload["fecha_fin"])
                            if payload.get("fecha_fin")
                            else None
                        ),
                        "activo": bool(payload.get("activo", True)),
                        "usar_producto_beneficiario": usar_producto_beneficiario,
                        "aplicar_a_todas_unidades_beneficiario": bool(
                            payload.get(
                                "aplicar_a_todas_unidades_beneficiario",
                                False
                            )
                        ),
                        "beneficiario_tipo": beneficiario_tipo,
                        "beneficiario_valor": (
                            Decimal(str(beneficiario_valor))
                            if beneficiario_valor is not None
                            else None
                        ),
                        "se_repite": bool(
                            payload.get("se_repite", False)
                        ),
                        "sync_status": "synced",
                        "sync_cursor": sync_cursor,
                        "version": int(payload.get("version", 1)),
                        "deleted_at": (
                            parse_datetime(payload["deleted_at"])
                            if payload.get("deleted_at")
                            else None
                        )
                    }

                    if payload.get("created_at"):
                        descuento_kwargs["created_at"] = parse_datetime(
                            payload["created_at"]
                        )

                    if payload.get("updated_at"):
                        descuento_kwargs["updated_at"] = parse_datetime(
                            payload["updated_at"]
                        )

                    descuento = Descuento(**descuento_kwargs)

                    db.add(descuento)

                    await db.flush()

                    for producto_data in productos:

                        producto_kwargs = {
                            "id": UUID(str(producto_data["id"])),
                            "empresa_uuid": empresa_uuid,
                            "descuento_id": descuento_id,
                            "producto_id": UUID(
                                str(producto_data["producto_id"])
                            ),
                            "sync_status": "synced",
                            "version": int(
                                producto_data.get("version", 1)
                            ),
                            "sync_cursor": (
                                await obtener_siguiente_descuento_productos_cursor(
                                    db,
                                    empresa_uuid
                                )
                            ),
                            "deleted_at": (
                                parse_datetime(producto_data["deleted_at"])
                                if producto_data.get("deleted_at")
                                else None
                            )
                        }

                        if producto_data.get("created_at"):
                            producto_kwargs["created_at"] = parse_datetime(
                                producto_data["created_at"]
                            )

                        if producto_data.get("updated_at"):
                            producto_kwargs["updated_at"] = parse_datetime(
                                producto_data["updated_at"]
                            )

                        db.add(
                            DescuentoProducto(**producto_kwargs)
                        )

                    for cliente_data in clientes:

                        cliente_kwargs = {
                            "id": UUID(str(cliente_data["id"])),
                            "empresa_uuid": empresa_uuid,
                            "descuento_id": descuento_id,
                            "cliente_id": UUID(
                                str(cliente_data["cliente_id"])
                            ),
                            "sync_status": "synced",
                            "version": int(
                                cliente_data.get("version", 1)
                            ),
                            "sync_cursor": (
                                await obtener_siguiente_descuento_clientes_cursor(
                                    db,
                                    empresa_uuid
                                )
                            ),
                            "deleted_at": (
                                parse_datetime(cliente_data["deleted_at"])
                                if cliente_data.get("deleted_at")
                                else None
                            )
                        }

                        if cliente_data.get("created_at"):
                            cliente_kwargs["created_at"] = parse_datetime(
                                cliente_data["created_at"]
                            )

                        if cliente_data.get("updated_at"):
                            cliente_kwargs["updated_at"] = parse_datetime(
                                cliente_data["updated_at"]
                            )

                        db.add(
                            DescuentoCliente(**cliente_kwargs)
                        )

                    for condicion_data in condiciones:

                        condicion_kwargs = {
                            "id": UUID(str(condicion_data["id"])),
                            "empresa_uuid": empresa_uuid,
                            "descuento_id": descuento_id,
                            "tipo": condicion_data["tipo"],
                            "operador": condicion_data["operador"],
                            "valor_numero": (
                                Decimal(str(condicion_data["valor_numero"]))
                                if condicion_data.get("valor_numero") is not None
                                else None
                            ),
                            "valor_numero_2": (
                                Decimal(str(condicion_data["valor_numero_2"]))
                                if condicion_data.get("valor_numero_2") is not None
                                else None
                            ),
                            "valor_texto": condicion_data.get("valor_texto"),
                            "valor_texto_2": condicion_data.get("valor_texto_2"),
                            "producto_id": (
                                UUID(str(condicion_data["producto_id"]))
                                if condicion_data.get("producto_id")
                                else None
                            ),
                            "cliente_id": (
                                UUID(str(condicion_data["cliente_id"]))
                                if condicion_data.get("cliente_id")
                                else None
                            ),
                            "metodo_pago_id": (
                                UUID(str(condicion_data["metodo_pago_id"]))
                                if condicion_data.get("metodo_pago_id")
                                else None
                            ),
                            "sync_status": "synced",
                            "version": int(
                                condicion_data.get("version", 1)
                            ),
                            "sync_cursor": (
                                await obtener_siguiente_descuento_condiciones_cursor(
                                    db,
                                    empresa_uuid
                                )
                            ),
                            "deleted_at": (
                                parse_datetime(condicion_data["deleted_at"])
                                if condicion_data.get("deleted_at")
                                else None
                            )
                        }

                        if condicion_data.get("created_at"):
                            condicion_kwargs["created_at"] = parse_datetime(
                                condicion_data["created_at"]
                            )

                        if condicion_data.get("updated_at"):
                            condicion_kwargs["updated_at"] = parse_datetime(
                                condicion_data["updated_at"]
                            )

                        db.add(
                            DescuentoCondicion(**condicion_kwargs)
                        )

                    for dia_data in dias_validados:

                        dia_kwargs = {
                            "id": dia_data["id"],
                            "empresa_uuid": empresa_uuid,
                            "descuento_id": descuento_id,
                            "dia": dia_data["dia"],
                            "sync_status": "synced",
                            "version": int(dia_data.get("version", 1)),
                            "sync_cursor": (
                                await obtener_siguiente_descuento_dias_cursor(
                                    db,
                                    empresa_uuid
                                )
                            ),
                            "deleted_at": (
                                parse_datetime(dia_data["deleted_at"])
                                if dia_data.get("deleted_at")
                                else None
                            )
                        }

                        if dia_data.get("created_at"):
                            dia_kwargs["created_at"] = parse_datetime(
                                dia_data["created_at"]
                            )

                        if dia_data.get("updated_at"):
                            dia_kwargs["updated_at"] = parse_datetime(
                                dia_data["updated_at"]
                            )

                        db.add(
                            DescuentoDia(**dia_kwargs)
                        )

                    await db.flush()

            
            elif item_type == "crear_auditoria_inventario":

                auditoria_id = UUID(
                    payload["id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "La auditoría de inventario no contiene empresa_uuid"
                    )

                q = await db.execute(
                    select(AuditoriaInventario).where(
                        AuditoriaInventario.id == auditoria_id,
                        AuditoriaInventario.empresa_uuid == empresa_uuid
                    )
                )

                auditoria = q.scalar_one_or_none()

                if not auditoria:

                    sync_cursor = (
                        await obtener_siguiente_auditorias_inventario_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    auditoria = AuditoriaInventario(
                        id=auditoria_id,

                        empresa_uuid=empresa_uuid,

                        sync_cursor=sync_cursor,

                        nombre=payload["nombre"],

                        tipo=payload.get(
                            "tipo",
                            "general"
                        ),

                        estado=payload.get(
                            "estado",
                            "preparacion"
                        ),

                        fecha_programada=(
                            parse_datetime(payload["fecha_programada"])
                            if payload.get("fecha_programada")
                            else None
                        ),

                        fecha_inicio=(
                            parse_datetime(payload["fecha_inicio"])
                            if payload.get("fecha_inicio")
                            else None
                        ),

                        fecha_finalizacion=(
                            parse_datetime(payload["fecha_finalizacion"])
                            if payload.get("fecha_finalizacion")
                            else None
                        ),

                        usuario_creador=UUID(
                            payload["usuario_creador"]
                        ),

                        observaciones=payload.get(
                            "observaciones"
                        ),

                        total_productos=payload.get(
                            "total_productos",
                            0
                        ),

                        productos_contados=payload.get(
                            "productos_contados",
                            0
                        ),

                        productos_con_diferencias=payload.get(
                            "productos_con_diferencias",
                            0
                        ),

                        version=int(
                            payload.get(
                                "version",
                                1
                            )
                        ),

                        sync_status="synced",

                        created_at=(
                            parse_datetime(payload["created_at"])
                            if payload.get("created_at")
                            else None
                        ),

                        updated_at=(
                            parse_datetime(payload["updated_at"])
                            if payload.get("updated_at")
                            else None
                        ),

                        deleted_at=(
                            parse_datetime(payload["deleted_at"])
                            if payload.get("deleted_at")
                            else None
                        )
                    )

                    db.add(auditoria)

                    await db.flush()

                    eventos_ws.append({
                        "tipo": "auditoria_inventario_actualizada",
                        "accion": "crear",
                        "empresa_uuid": str(auditoria.empresa_uuid),
                        "auditoria_id": str(auditoria.id),
                        "version": auditoria.version,
                        "sync_cursor": auditoria.sync_cursor
                    })
        
            elif item_type == "actualizar_conteo_auditoria":

                empresa_uuid = payload.get("empresa_uuid")
                auditoria_id = UUID(payload["auditoria_id"])
                detalle_id = UUID(payload["detalle_id"])
                producto_uuid = UUID(payload["producto_uuid"])

                if not empresa_uuid:
                    raise ValueError(
                        "El conteo no contiene empresa_uuid"
                    )

                cantidad_contada = Decimal(
                    str(payload.get("cantidad_contada"))
                )

                if not cantidad_contada.is_finite() or cantidad_contada < 0:
                    raise ValueError(
                        "La cantidad contada no es válida"
                    )

                q = await db.execute(
                    select(AuditoriaInventario)
                    .where(
                        AuditoriaInventario.id == auditoria_id,
                        AuditoriaInventario.empresa_uuid == empresa_uuid
                    )
                    .with_for_update()
                )

                auditoria = q.scalar_one_or_none()

                if not auditoria:
                    raise ValueError(
                        "La auditoría no existe en el servidor"
                    )

                if auditoria.estado != "en_conteo":
                    raise ValueError(
                        "La auditoría no está disponible para registrar conteos"
                    )

                q = await db.execute(
                    select(AuditoriaInventarioDetalle)
                    .where(
                        AuditoriaInventarioDetalle.id == detalle_id,
                        AuditoriaInventarioDetalle.auditoria_id == auditoria_id,
                        AuditoriaInventarioDetalle.producto_uuid == producto_uuid,
                        AuditoriaInventarioDetalle.empresa_uuid == empresa_uuid
                    )
                    .with_for_update()
                )

                detalle = q.scalar_one_or_none()

                if not detalle:
                    raise ValueError(
                        "No se encontró el producto dentro de esta auditoría"
                    )

                sync_cursor = (
                    await obtener_siguiente_auditorias_inventario_detalles_cursor(
                        db,
                        empresa_uuid
                    )
                )

                detalle.cantidad_contada = cantidad_contada

                detalle.diferencia = (
                    cantidad_contada - detalle.stock_teorico
                )

                detalle.valor_diferencia = (
                    detalle.diferencia * detalle.costo_unitario
                )

                detalle.estado = "contado"

                detalle.updated_at = (
                    parse_datetime(payload.get("updated_at"))
                    or datetime.now(timezone.utc)
                )

                detalle.version = int(payload.get("version", 1))
                detalle.sync_cursor = sync_cursor
                detalle.sync_status = "synced"

                await db.flush()

                q = await db.execute(
                    select(
                        func.count(AuditoriaInventarioDetalle.id)
                    ).where(
                        AuditoriaInventarioDetalle.auditoria_id == auditoria_id,
                        AuditoriaInventarioDetalle.empresa_uuid == empresa_uuid,
                        AuditoriaInventarioDetalle.cantidad_contada.is_not(None)
                    )
                )

                productos_contados = q.scalar_one() or 0

                q = await db.execute(
                    select(
                        func.count(AuditoriaInventarioDetalle.id)
                    ).where(
                        AuditoriaInventarioDetalle.auditoria_id == auditoria_id,
                        AuditoriaInventarioDetalle.empresa_uuid == empresa_uuid,
                        AuditoriaInventarioDetalle.cantidad_contada.is_not(None),
                        AuditoriaInventarioDetalle.diferencia != 0
                    )
                )

                productos_con_diferencias = q.scalar_one() or 0

                auditoria.productos_contados = productos_contados

                auditoria.productos_con_diferencias = (
                    productos_con_diferencias
                )

                auditoria.version = (
                    (auditoria.version or 1) + 1
                )

                auditoria.updated_at = datetime.now(timezone.utc)
                auditoria.sync_status = "synced"

                await db.flush()

                eventos_ws.append({
                    "tipo": "auditoria_inventario_actualizada",
                    "accion": "crear",
                    "empresa_uuid": str(auditoria.empresa_uuid),
                    "auditoria_id": str(auditoria.id),
                    "detalle_id": str(detalle.id),
                    "version": detalle.version,
                    "sync_cursor": detalle.sync_cursor
                }) 
                      
            elif item_type == "iniciar_conteo_auditoria":

                auditoria_id = UUID(
                    payload["auditoria_id"]
                )

                empresa_uuid = payload.get(
                    "empresa_uuid"
                )

                if not empresa_uuid:
                    raise ValueError(
                        "El inicio de auditoría no contiene empresa_uuid"
                    )

                lote_numero = int(
                    payload.get("lote_numero", 1)
                )

                total_lotes = int(
                    payload.get("total_lotes", 1)
                )

                total_detalles = int(
                    payload.get("total_detalles", 0)
                )

                if lote_numero < 1 or lote_numero > total_lotes:
                    raise ValueError("Número de lote inválido")

                q = await db.execute(
                    select(AuditoriaInventario).where(
                        AuditoriaInventario.id == auditoria_id,
                        AuditoriaInventario.empresa_uuid == empresa_uuid
                    ).with_for_update()
                )

                auditoria = q.scalar_one_or_none()

                if not auditoria:
                    raise ValueError(
                        "La auditoría no existe en el servidor"
                    )

                if auditoria.estado not in ("preparacion", "en_conteo"):
                    raise ValueError(
                        "La auditoría no está disponible para recibir detalles"
                    )

                detalles = payload.get("detalles", [])

                if len(detalles) > 50:
                    raise ValueError(
                        "El lote supera el máximo de 50 detalles"
                    )

                for detalle in detalles:

                    detalle_id = UUID(
                        detalle["id"]
                    )

                    producto_uuid = UUID(
                        detalle["producto_uuid"]
                    )

                    existente = await db.execute(
                        select(AuditoriaInventarioDetalle.id).where(
                            AuditoriaInventarioDetalle.auditoria_id == auditoria_id,
                            AuditoriaInventarioDetalle.producto_uuid == producto_uuid
                        )
                    )

                    if existente.scalar_one_or_none():
                        continue

                    sync_cursor = (
                        await obtener_siguiente_auditorias_inventario_detalles_cursor(
                            db,
                            empresa_uuid
                        )
                    )

                    nuevo_detalle = AuditoriaInventarioDetalle(
                        id=detalle_id,

                        empresa_uuid=empresa_uuid,

                        auditoria_id=auditoria_id,

                        producto_uuid=producto_uuid,

                        stock_teorico=detalle.get(
                            "stock_teorico",
                            0
                        ),

                        cantidad_contada=detalle.get(
                            "cantidad_contada"
                        ),

                        diferencia=detalle.get(
                            "diferencia",
                            0
                        ),

                        costo_unitario=detalle.get(
                            "costo_unitario",
                            0
                        ),

                        valor_diferencia=detalle.get(
                            "valor_diferencia",
                            0
                        ),

                        estado=detalle.get(
                            "estado",
                            "pendiente"
                        ),

                        requiere_reconteo=detalle.get(
                            "requiere_reconteo",
                            False
                        ),

                        observacion=detalle.get(
                            "observacion"
                        ),

                        sync_cursor=sync_cursor,

                        version=int(
                            detalle.get(
                                "version",
                                1
                            )
                        ),

                        sync_status="synced",

                        created_at=(
                            parse_datetime(detalle["created_at"])
                            if detalle.get("created_at")
                            else None
                        ),

                        updated_at=(
                            parse_datetime(detalle["updated_at"])
                            if detalle.get("updated_at")
                            else None
                        )
                    )

                    db.add(nuevo_detalle)

                # Actualizar el estado solamente si todavía está en preparación.
                # Los siguientes lotes no deben reiniciar la auditoría.

                if auditoria.estado == "preparacion":

                    auditoria.estado = "en_conteo"

                    auditoria.fecha_inicio = parse_datetime(
                        payload["auditoria"]["fecha_inicio"]
                    )

                    auditoria.productos_contados = 0

                    auditoria.productos_con_diferencias = 0

                    auditoria.version = int(
                        payload["auditoria"].get("version", 1)
                    )

                auditoria.total_productos = total_detalles

                auditoria.sync_status = "synced"

                await db.flush()

                eventos_ws.append({
                    "tipo": "auditoria_inventario_actualizada",
                    "accion": "iniciar_conteo",
                    "empresa_uuid": str(auditoria.empresa_uuid),
                    "auditoria_id": str(auditoria.id),
                    "lote_numero": lote_numero,
                    "total_lotes": total_lotes,
                    "total_detalles": total_detalles,
                    "version": auditoria.version,
                    "sync_cursor": auditoria.sync_cursor
                })

            
            elif item_type == "crear_abono_cliente":

                abono_id = UUID(payload["id"])

                q = await db.execute(
                    select(AbonoCliente).where(
                        AbonoCliente.id == abono_id,
                        AbonoCliente.empresa_uuid == payload["empresa_uuid"]
                    )
                )

                abono = q.scalar_one_or_none()

                if not abono:

                    siguiente_cursor = await obtener_siguiente_abonos_clientes_cursor(
                        db,
                        payload["empresa_uuid"]
                    )

                    abono = AbonoCliente(
                        id=abono_id,
                        empresa_uuid=payload["empresa_uuid"],
                        cliente_id=UUID(payload["cliente_id"]),
                        monto_total=payload.get("monto_total", 0),
                        usuario_id=(
                            UUID(payload["usuario_id"])
                            if payload.get("usuario_id")
                            else None
                        ),
                        caja_id=(
                            UUID(payload["caja_id"])
                            if payload.get("caja_id")
                            else None
                        ),
                        observacion=payload.get("observacion"),
                        estado=payload.get("estado", "completado"),
                        version=payload.get("version", 1),
                        sync_cursor=siguiente_cursor,
                        sync_status="synced",
                        created_at=(
                            parse_datetime(payload["created_at"])
                            if payload.get("created_at")
                            else None
                        ),
                        updated_at=(
                            parse_datetime(payload["updated_at"])
                            if payload.get("updated_at")
                            else None
                        )
             
                    )

                    db.add(abono)

                    await db.flush()
            """ elif item_type == "create_producto":

                q = await db.execute(
                    select(Product).where(
                        Product.uuid == payload["uuid"]
                    )
                )

                exists = q.scalar_one_or_none()

                if not exists:

                    product = Product(
                        uuid=payload["uuid"],
                        empresa_uuid=payload.get("empresa_uuid"),
                        nombre=payload.get("nombre"),
                        precio=payload.get("precio"),
                        stock=payload.get("stock"),
                        codigo_barra=payload.get("codigo_barra"),
                        categoria=payload.get("categoria"),
                    )

                    db.add(product) """

        await db.commit()

        for alerta in alertas_stock:
            await _notificar_alerta_stock(alerta, background_tasks)

        for notificacion in notificaciones_stock:
            if VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY:
                background_tasks.add_task(
                    enviar_notificacion_entrada_stock,
                    notificacion["empresa_uuid"],
                    notificacion["producto_uuid"],
                    notificacion["nombre_producto"],
                    notificacion["cantidad"],
                    notificacion["movimiento_id"],
                )
                logger.info(
                    "Push de producto_sumarstock programado: "
                    "empresa=%s, producto=%s, movimiento=%s",
                    notificacion["empresa_uuid"],
                    notificacion["producto_uuid"],
                    notificacion["movimiento_id"],
                )
            else:
                logger.warning(
                    "Push omitido para producto_sumarstock %s: "
                    "las claves VAPID no están configuradas",
                    notificacion["movimiento_id"],
                )
        
        for evento in eventos_ws:
            try:
                await enviar_evento(
                    evento["empresa_uuid"],
                    evento
                )
            except Exception:
                logger.exception(
                    "ERROR ENVIANDO EVENTO WEBSOCKET DE SINCRONIZACIÓN"
                )

        return {
            "ok": True,
            "results_stock": resultados_stock
        }

    except Exception as e:

        await db.rollback()
        import traceback

        traceback.print_exc()
        raise HTTPException(
            status_code=500,
            detail=str(e)
        )

@app.get("/sync/empresa/changes")
async def company_changes(
    authorization: str = Header(None),

    empresa_uuid: str | None = None,
    since: str | None = None,
    db: AsyncSession = Depends(get_db)
):

    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    
    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Company).where(
        Company.uuid == empresa_uuid
    )

    if since:

        since_dt = parser.isoparse(since)

        since_dt = since_dt.replace(
            tzinfo=None
        )

        query = query.where(
            Company.updated_at > since_dt
        )

    q = await db.execute(query)

    company = q.scalar_one_or_none()

    if not company:
        return []

    return [
        {
            "uuid": company.uuid,
            "nombre": company.nombre,
            "telefono": company.telefono,
            "rnc": company.rnc,
            "direccion": company.direccion,
            "ncf": company.ncf,
            "uso_balanza": company.uso_balanza,
            "facturas_electronicas": company.facturas_electronicas,
            "version": company.version,
            "sync_status": company.sync_status,
            "updated_at":
                company.updated_at.isoformat()
                if company.updated_at
                else None
        }
    ]
    
@app.get("/sync/usuarios/changes")
async def users_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(User).where(
        User.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            User.sync_cursor > cursor
        )

    query = query.order_by(
        User.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    users = result.scalars().all()

    print(
        "SYNC USUARIOS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(users),
            "primer_cursor": (
                users[0].sync_cursor
                if users
                else None
            ),
            "ultimo_cursor": (
                users[-1].sync_cursor
                if users
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(u.id),

                "empresa_uuid":
                    u.empresa_uuid,

                "nombre":
                    u.nombre,

                "usuario":
                    u.usuario,

                "activo":
                    u.activo,

                "permitir_nube":
                    u.permitir_nube,

                "token":
                    u.token,

                "codigo":
                    u.codigo,

                "sync_status":
                    u.sync_status,

                "version":
                    u.version,

                "sync_cursor":
                    u.sync_cursor,

                "deleted_at":
                    u.deleted_at.isoformat()
                    if u.deleted_at
                    else None,

                "created_at":
                    u.created_at.isoformat()
                    if u.created_at
                    else None,

                "updated_at":
                    u.updated_at.isoformat()
                    if u.updated_at
                    else None
            }
            for u in users
        ],

        "has_more":
            len(users) == limit
    }
     
@app.get("/sync/cajas_config/changes")
async def cajas_config_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(CajaConfig).where(
        CajaConfig.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            CajaConfig.sync_cursor > cursor
        )

    query = query.order_by(
        CajaConfig.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    cajas = result.scalars().all()

    print(
        "SYNC CAJAS CONFIG:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(cajas),
            "primer_cursor": (
                cajas[0].sync_cursor
                if cajas
                else None
            ),
            "ultimo_cursor": (
                cajas[-1].sync_cursor
                if cajas
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(c.id),

                "empresa_uuid":
                    c.empresa_uuid,

                "nombre":
                    c.nombre,

                "activa":
                    c.activa,

                "sync_status":
                    c.sync_status,

                "sync_cursor":
                    c.sync_cursor,

                "deleted_at":
                    c.deleted_at.isoformat()
                    if c.deleted_at
                    else None,

                "updated_at":
                    c.updated_at.isoformat()
                    if c.updated_at
                    else None,

                "version":
                    c.version,

                "created_at":
                    c.created_at.isoformat()
                    if c.created_at
                    else None
            }
            for c in cajas
        ],

        "has_more":
            len(cajas) == limit
    }
     
@app.get("/sync/cajas/changes")
async def cajas_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Caja).where(
        Caja.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Caja.sync_cursor > cursor
        )

    query = query.order_by(
        Caja.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    cajas = result.scalars().all()

    print(
        "SYNC CAJAS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(cajas),
            "primer_cursor": (
                cajas[0].sync_cursor
                if cajas
                else None
            ),
            "ultimo_cursor": (
                cajas[-1].sync_cursor
                if cajas
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(c.id),
                "empresa_uuid": c.empresa_uuid,
                "caja_config_id": (
                    str(c.caja_config_id)
                    if c.caja_config_id
                    else None
                ),

                "numero_sesion": (
                    int(c.numero_sesion)
                    if c.numero_sesion is not None
                    else None
                ),

                "usuario_id": (
                    str(c.usuario_id)
                    if c.usuario_id
                    else None
                ),

                "monto_inicial": float(
                    c.monto_inicial or 0
                ),

                "monto_contado": (
                    float(c.monto_contado)
                    if c.monto_contado is not None
                    else None
                ),

                "diferencia": (
                    float(c.diferencia)
                    if c.diferencia is not None
                    else None
                ),

                "observacion": c.observacion,
                "motivo_cierre": c.motivo_cierre,
                "tipo_cierre": c.tipo_cierre,

                "cerrada_por": (
                    str(c.cerrada_por)
                    if c.cerrada_por
                    else None
                ),

                "estado": c.estado,
                "sync_status": c.sync_status,
                "version": c.version,

                "sync_cursor": (
                    int(c.sync_cursor)
                    if c.sync_cursor is not None
                    else None
                ),

                "fecha_apertura": (
                    c.fecha_apertura.isoformat()
                    if c.fecha_apertura
                    else None
                ),

                "fecha_cierre": (
                    c.fecha_cierre.isoformat()
                    if c.fecha_cierre
                    else None
                ),

                "updated_at": (
                    c.updated_at.isoformat()
                    if c.updated_at
                    else None
                ),

                "created_at": (
                    c.created_at.isoformat()
                    if c.created_at
                    else None
                ),

                "deleted_at": (
                    c.deleted_at.isoformat()
                    if getattr(c, "deleted_at", None)
                    else None
                )
            }
            for c in cajas
        ],
        "has_more": len(cajas) == limit
    }
    
@app.get("/sync/caja_movimientos/changes")
async def caja_movimientos_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(CajaMovimiento).where(
        CajaMovimiento.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            CajaMovimiento.sync_cursor > cursor
        )

    query = query.order_by(
        CajaMovimiento.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    movimientos = result.scalars().all()

    print(
        "SYNC CAJA MOVIMIENTOS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(movimientos),
            "primer_cursor": (
                movimientos[0].sync_cursor
                if movimientos
                else None
            ),
            "ultimo_cursor": (
                movimientos[-1].sync_cursor
                if movimientos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(m.id),

                "empresa_uuid":
                    m.empresa_uuid,

                "caja_id":
                    str(m.caja_id)
                    if m.caja_id
                    else None,

                "usuario_id":
                    str(m.usuario_id)
                    if m.usuario_id
                    else None,

                "venta_id":
                    str(m.venta_id)
                    if m.venta_id
                    else None,

                "tipo":
                    m.tipo,

                "monto":
                    float(m.monto or 0),

                "descripcion":
                    m.descripcion,

                "solicitado_por":
                    str(m.solicitado_por)
                    if m.solicitado_por
                    else None,

                "autorizado_por":
                    str(m.autorizado_por)
                    if m.autorizado_por
                    else None,

                "requiere_autorizacion":
                    m.requiere_autorizacion,

                "estado_autorizacion":
                    m.estado_autorizacion,

                "fecha_autorizacion":
                    m.fecha_autorizacion.isoformat()
                    if m.fecha_autorizacion
                    else None,

                "sync_status":
                    m.sync_status,

                "sync_cursor":
                    m.sync_cursor,

                "updated_at":
                    m.updated_at.isoformat()
                    if m.updated_at
                    else None,

                "created_at":
                    m.created_at.isoformat()
                    if m.created_at
                    else None
            }
            for m in movimientos
        ],

        "has_more":
            len(movimientos) == limit
    }
    



@app.get("/sync/productos/changes")
async def productos_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    stock_snapshot_cursor = (
        select(
            func.max(HistorialStock.sync_cursor)
        )
        .where(
            HistorialStock.empresa_uuid == Producto.empresa_uuid,
            HistorialStock.producto_id == Producto.id
        )
        .correlate(Producto)
        .scalar_subquery()
    )

    query = select(
        Producto,
        func.coalesce(
            stock_snapshot_cursor,
            0
        ).label("stock_snapshot_cursor")
    ).where(
        Producto.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Producto.sync_cursor > cursor
        )

    query = query.order_by(
        Producto.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    filas = result.all()

    productos = [
        (
            fila[0],
            int(fila[1] or 0)
        )
        for fila in filas
    ]

    print(
        "SYNC PRODUCTOS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(productos),
            "primer_cursor": (
                productos[0][0].sync_cursor
                if productos
                else None
            ),
            "ultimo_cursor": (
                productos[-1][0].sync_cursor
                if productos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(p.id),
                "empresa_uuid": p.empresa_uuid,
                "codigo_barras": p.codigo_barras,
                "codigo_balanza": p.codigo_balanza,
                "codigo_interno": p.codigo_interno,
                "es_balanza": p.es_balanza,
                "nombre": p.nombre,
                "precio": float(p.precio or 0),
                "costo": float(p.costo or 0),
                "margen": float(p.margen or 0),
                "stock": float(p.stock or 0),

                "stock_snapshot_cursor": snapshot_cursor,

                "stock_minimo": float(p.stock_minimo or 0),
                "itbis": float(p.itbis or 0),
                "unidad_id": (
                    str(p.unidad_id)
                    if p.unidad_id
                    else None
                ),
                "activo": p.activo,
                "sync_status": p.sync_status,
                "version": p.version,
                "sync_cursor": (
                    int(p.sync_cursor)
                    if p.sync_cursor is not None
                    else None
                ),
                "updated_at": (
                    p.updated_at.isoformat()
                    if p.updated_at
                    else None
                ),
                "created_at": (
                    p.created_at.isoformat()
                    if p.created_at
                    else None
                ),
                "deleted_at": (
                    p.deleted_at.isoformat()
                    if p.deleted_at
                    else None
                )
            }
            for p, snapshot_cursor in productos
        ],
        "has_more":
            len(productos) == limit
    }
 


@app.get("/sync/historial-stock/changes")
async def historial_stock_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    movimiento_id: str | None = None,
    offset: int = 0,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token de autenticación requerido"
        )

    esquema, separador, token = authorization.partition(" ")

    if (
        not separador
        or esquema.lower() != "bearer"
        or not token.strip()
    ):
        raise HTTPException(
            status_code=401,
            detail="Token de autenticación inválido"
        )

    usuario_actual = await verificar_token(
        token.strip(),
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    if limit < 1 or limit > 5000:
        raise HTTPException(
            status_code=422,
            detail="El límite debe estar entre 1 y 5000"
        )

    if offset < 0:
        raise HTTPException(
            status_code=422,
            detail="El offset no puede ser negativo"
        )

    if cursor is not None and cursor < 0:
        raise HTTPException(
            status_code=422,
            detail="El cursor no puede ser negativo"
        )

    query = select(
        HistorialStock
    ).where(
        HistorialStock.empresa_uuid == empresa_uuid
    )

    if movimiento_id:
        query = query.where(
            HistorialStock.movimiento_id == movimiento_id
        )

    elif cursor is not None:
        query = query.where(
            HistorialStock.sync_cursor > cursor
        )

    else:
        query = query.offset(offset)

    query = query.order_by(
        HistorialStock.sync_cursor.asc(),
        HistorialStock.movimiento_id.asc()
    )

    # Traemos un registro adicional para saber
    # con certeza si existe otra página.
    query = query.limit(limit + 1)

    result = await db.execute(query)

    filas = result.scalars().all()

    has_more = len(filas) > limit

    movimientos = filas[:limit]

    print(
        "SYNC HISTORIAL STOCK:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "movimiento_id": movimiento_id,
            "offset": offset,
            "cantidad": len(movimientos),
            "has_more": has_more,
            "primer_cursor": (
                movimientos[0].sync_cursor
                if movimientos
                else None
            ),
            "ultimo_cursor": (
                movimientos[-1].sync_cursor
                if movimientos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "movimiento_id":
                    str(m.movimiento_id),

                "operacion_id":
                    str(m.operacion_id),

                "empresa_uuid":
                    m.empresa_uuid,

                "producto_id":
                    str(m.producto_id),

                "tipo_movimiento":
                    m.tipo_movimiento,

                "cantidad":
                    float(m.cantidad or 0),

                "stock_antes":
                    float(m.stock_antes or 0),

                "stock_despues":
                    float(m.stock_despues or 0),

                "referencia":
                    m.referencia,

                "usuario_id":
                    str(m.usuario_id)
                    if m.usuario_id
                    else None,

                "procesado_en":
                    m.procesado_en.isoformat()
                    if m.procesado_en
                    else None,

                "created_at":
                    m.created_at.isoformat()
                    if m.created_at
                    else None,

                "sync_cursor":
                    m.sync_cursor
            }
            for m in movimientos
        ],

        "has_more": has_more
    }

@app.get("/sync/ventas/changes")
async def ventas_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Venta).where(
        Venta.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Venta.sync_cursor > cursor
        )

    query = query.order_by(
        Venta.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    ventas = result.scalars().all()

    print(
        "SYNC VENTAS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(ventas),
            "primer_cursor": (
                ventas[0].sync_cursor
                if ventas
                else None
            ),
            "ultimo_cursor": (
                ventas[-1].sync_cursor
                if ventas
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(v.id),

                "empresa_uuid":
                    v.empresa_uuid,

                "cliente_id":
                    str(v.cliente_id)
                    if v.cliente_id
                    else None,
                    
                "atendido_por":
                    str(v.atendido_por)
                    if v.atendido_por
                    else None,
                    
                "caja_id":
                    str(v.caja_id)
                    if v.caja_id
                    else None,

                "total":
                    float(v.total or 0),

                "monto_pagado":
                    float(v.monto_pagado or 0),

                "monto_pendiente":
                    float(v.monto_pendiente or 0),

                "cambio":
                    float(v.cambio or 0),
                    
                "subtotal":
                    float(v.subtotal or 0),
                    
                "itbis":
                    float(v.itbis or 0),
                    
                "descuento_tipo":
                    v.descuento_tipo,
                    
                "descuento_porcentaje":
                    float(v.descuento_porcentaje or 0),
                    
                "descuento_monto":
                    float(v.descuento_monto or 0),
                    
            
                "sync_status":
                    v.sync_status,

                "version":
                    v.version,

                "sync_cursor":
                    v.sync_cursor,

                "observacion":
                    v.observacion,

                "motivo_anulacion":
                    v.motivo_anulacion,

                "tipo_pago":
                    v.tipo_pago,

                "fecha":
                    v.fecha.isoformat()
                    if v.fecha
                    else None,

                "fecha_vencimiento":
                    v.fecha_vencimiento.isoformat()
                    if v.fecha_vencimiento
                    else None,

                "estado":
                    v.estado,

                "deleted_at":
                    v.deleted_at.isoformat()
                    if v.deleted_at
                    else None,

                "created_at":
                    v.created_at.isoformat()
                    if v.created_at
                    else None,

                "updated_at":
                    v.updated_at.isoformat()
                    if v.updated_at
                    else None
            }
            for v in ventas
        ],

        "has_more":
            len(ventas) == limit
    }
    
@app.get("/sync/pagos/changes")
async def pagos_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Pago).where(
        Pago.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Pago.sync_cursor > cursor
        )

    query = query.order_by(
        Pago.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    pagos = result.scalars().all()

    print(
        "SYNC PAGOS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(pagos),
            "primer_cursor": (
                pagos[0].sync_cursor
                if pagos
                else None
            ),
            "ultimo_cursor": (
                pagos[-1].sync_cursor
                if pagos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(p.id),

                "empresa_uuid":
                    p.empresa_uuid,

                "cliente_id":
                    str(p.cliente_id)
                    if p.cliente_id
                    else None,
                    
                "abono_global_id":
                    str(p.abono_global_id)
                    if p.abono_global_id
                    else None,

                "venta_id":
                    str(p.venta_id),

                "metodo_pago_id":
                    str(p.metodo_pago_id),

                "monto":
                    float(p.monto or 0),

                "referencia":
                    p.referencia,

                "autorizacion":
                    p.autorizacion,

                "ultimos_4":
                    p.ultimos_4,

                "banco":
                    p.banco,

                "observacion":
                    p.observacion,

                "estado":
                    p.estado,

                "fecha":
                    p.fecha.isoformat()
                    if p.fecha
                    else None,

                "sync_status":
                    p.sync_status,

                "version":
                    p.version,

                "sync_cursor":
                    p.sync_cursor,

                "deleted_at":
                    p.deleted_at.isoformat()
                    if p.deleted_at
                    else None,

                "created_at":
                    p.created_at.isoformat()
                    if p.created_at
                    else None,

                "updated_at":
                    p.updated_at.isoformat()
                    if p.updated_at
                    else None
            }
            for p in pagos
        ],

        "has_more":
            len(pagos) == limit
    }
    
@app.get("/sync/venta-detalles/changes")
async def venta_detalles_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(VentaDetalle).where(
        VentaDetalle.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            VentaDetalle.sync_cursor > cursor
        )

    query = query.order_by(
        VentaDetalle.sync_cursor.asc()
    )

    query = query.limit(limit)

    result = await db.execute(query)

    detalles = result.scalars().all()

    print(
        "SYNC VENTA DETALLES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(detalles),
            "primer_cursor": (
                detalles[0].sync_cursor
                if detalles
                else None
            ),
            "ultimo_cursor": (
                detalles[-1].sync_cursor
                if detalles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(d.id),

                "empresa_uuid": d.empresa_uuid,

                "venta_id": (
                    str(d.venta_id)
                    if d.venta_id
                    else None
                ),

                "producto_id": str(d.producto_id),

                "cantidad": float(d.cantidad or 0),

                "precio_unitario": float(
                    d.precio_unitario or 0
                ),

                "subtotal": float(d.subtotal or 0),

                "descuento_tipo": d.descuento_tipo,

                "descuento_porcentaje": float(
                    d.descuento_porcentaje or 0
                ),

                "descuento_monto": float(
                    d.descuento_monto or 0
                ),

                "descuentos_promocionales": (
                    d.descuentos_promocionales or []
                ),

                "tasa_itbis": float(
                    d.tasa_itbis or 0
                ),

                "itbis": float(d.itbis or 0),


                "itbis_neto": float(
                    d.itbis_neto or 0
                ),

                "reduccion_itbis": float(
                    d.reduccion_itbis or 0
                ),

                "base_imponible": float(
                    d.base_imponible or 0
                ),

                "descuento_global_asignado": float(
                    d.descuento_global_asignado or 0
                ),

                "total": float(d.total or 0),

                "sync_status": d.sync_status,

                "version": d.version,

                "sync_cursor": d.sync_cursor,

                "deleted_at": (
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None
                ),

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in detalles
        ],

        "has_more": len(detalles) == limit
    }
    
@app.get("/sync/unidades_medida/changes")
async def unidades_medida_changes(
    empresa_uuid: str,
    since: str | None = None,
    limit: int = 5000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(UnidadMedida).where(
        UnidadMedida.empresa_uuid == empresa_uuid
    )

    if since:

        since_dt = parser.isoparse(since)

        if since_dt.tzinfo:
            since_dt = since_dt.replace(
                tzinfo=None
            )

        query = query.where(
            UnidadMedida.updated_at > since_dt
        )

    query = query.order_by(
        UnidadMedida.updated_at.asc()
    )

    query = query.limit(limit).offset(offset)

    result = await db.execute(query)

    unidades = result.scalars().all()

    return {
        "items": [
            {
                "id": str(u.id),

                "empresa_uuid":
                    u.empresa_uuid,

                "nombre":
                    u.nombre,

                "plural":
                    u.plural,

                "permitir_decimal":
                    u.permitir_decimal,

                "sync_status":
                    u.sync_status,

                "version":
                    u.version,

                "updated_at":
                    u.updated_at.isoformat()
                    if u.updated_at
                    else None,

                "created_at":
                    u.created_at.isoformat()
                    if u.created_at
                    else None,

                "deleted_at":
                    u.deleted_at.isoformat()
                    if u.deleted_at
                    else None
            }
            for u in unidades
        ],
        "has_more": len(unidades) == limit
    }
    
@app.get("/sync/roles/changes")
async def roles_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token no proporcionado"
        )

    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Rol).where(
        Rol.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Rol.sync_cursor > cursor
        )

    query = query.order_by(
        Rol.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    roles = result.scalars().all()

    print(
        "SYNC ROLES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(roles),
            "primer_cursor": (
                roles[0].sync_cursor
                if roles
                else None
            ),
            "ultimo_cursor": (
                roles[-1].sync_cursor
                if roles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id":
                    str(r.id),

                "empresa_uuid":
                    r.empresa_uuid,

                "nombre":
                    r.nombre,

                "descripcion":
                    r.descripcion,

                "sync_status":
                    r.sync_status,

                "nivel":
                    r.nivel,

                "version":
                    r.version,

                "sync_cursor":
                    r.sync_cursor,

                "updated_at":
                    r.updated_at.isoformat()
                    if r.updated_at
                    else None,

                "created_at":
                    r.created_at.isoformat()
                    if r.created_at
                    else None,

                "deleted_at":
                    r.deleted_at.isoformat()
                    if r.deleted_at
                    else None
            }
            for r in roles
        ],

        "has_more":
            len(roles) == limit
    }
    
@app.get("/sync/usuario-roles/changes")
async def usuario_roles_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(UsuarioRol).where(
        UsuarioRol.empresa_uuid == empresa_uuid
    )

    if cursor is not None:

        query = query.where(
            UsuarioRol.sync_cursor > cursor
        )

    query = query.order_by(
        UsuarioRol.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    usuario_roles = result.scalars().all()

    print(
        "SYNC USUARIO ROLES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(usuario_roles),
            "primer_cursor": (
                usuario_roles[0].sync_cursor
                if usuario_roles
                else None
            ),
            "ultimo_cursor": (
                usuario_roles[-1].sync_cursor
                if usuario_roles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "usuario_id":
                    str(ur.usuario_id),

                "rol_id":
                    str(ur.rol_id),

                "empresa_uuid":
                    str(ur.empresa_uuid),

                "sync_status":
                    ur.sync_status,

                "version":
                    ur.version,

                "sync_cursor":
                    ur.sync_cursor,

                "updated_at":
                    ur.updated_at.isoformat()
                    if ur.updated_at
                    else None,

                "created_at":
                    ur.created_at.isoformat()
                    if ur.created_at
                    else None,

                "deleted_at":
                    ur.deleted_at.isoformat()
                    if ur.deleted_at
                    else None
            }
            for ur in usuario_roles
        ],

        "has_more":
            len(usuario_roles) == limit
    }

@app.get("/sync/rol-permisos/changes")
async def rol_permisos_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(RolPermiso).where(
        RolPermiso.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            RolPermiso.sync_cursor > cursor
        )

    query = query.order_by(
        RolPermiso.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    rol_permisos = result.scalars().all()

    print(
        "SYNC ROL_PERMISOS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(rol_permisos),
            "primer_cursor": (
                rol_permisos[0].sync_cursor
                if rol_permisos
                else None
            ),
            "ultimo_cursor": (
                rol_permisos[-1].sync_cursor
                if rol_permisos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "empresa_uuid":
                    rp.empresa_uuid,

                "rol_id":
                    str(rp.rol_id),

                "permiso_id":
                    str(rp.permiso_id),

                "sync_status":
                    rp.sync_status,

                "version":
                    rp.version,

                "sync_cursor":
                    rp.sync_cursor,

                "updated_at":
                    rp.updated_at.isoformat()
                    if rp.updated_at
                    else None,

                "created_at":
                    rp.created_at.isoformat()
                    if rp.created_at
                    else None,

                "deleted_at":
                    rp.deleted_at.isoformat()
                    if rp.deleted_at
                    else None
            }
            for rp in rol_permisos
        ],

        "has_more":
            len(rol_permisos) == limit
    }
    
@app.get("/sync/metodos-pago/changes")
async def metodos_pago_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(MetodoPago).where(
        MetodoPago.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            MetodoPago.sync_cursor > cursor
        )

    query = query.order_by(
        MetodoPago.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    metodos_pago = result.scalars().all()

    print(
        "SYNC METODOS DE PAGO:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(metodos_pago),
            "primer_cursor": (
                metodos_pago[0].sync_cursor
                if metodos_pago
                else None
            ),
            "ultimo_cursor": (
                metodos_pago[-1].sync_cursor
                if metodos_pago
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(mp.id),

                "empresa_uuid":
                    mp.empresa_uuid,

                "nombre":
                    mp.nombre,

                "activo":
                    mp.activo,

                "created_at":
                    mp.created_at.isoformat()
                    if mp.created_at
                    else None,

                "updated_at":
                    mp.updated_at.isoformat()
                    if mp.updated_at
                    else None,

                "sync_status":
                    mp.sync_status,

                "version":
                    mp.version,

                "sync_cursor":
                    mp.sync_cursor
            }
            for mp in metodos_pago
        ],

        "has_more":
            len(metodos_pago) == limit
    }
       
@app.get("/sync/clientes/changes")
async def clientes_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Cliente).where(
        Cliente.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Cliente.sync_cursor > cursor
        )

    query = query.order_by(
        Cliente.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    clientes = result.scalars().all()

    print(
        "SYNC CLIENTES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(clientes),
            "primer_cursor": (
                clientes[0].sync_cursor
                if clientes
                else None
            ),
            "ultimo_cursor": (
                clientes[-1].sync_cursor
                if clientes
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id":
                    str(cliente.id),

                "codigo":
                    cliente.codigo,

                "nombre":
                    cliente.nombre,

                "telefono":
                    cliente.telefono,

                "email":
                    cliente.email,

                "direccion":
                    cliente.direccion,

                "ciudad":
                    cliente.ciudad,

                "sector":
                    cliente.sector,

                "documento":
                    cliente.documento,

                "limite_credito":
                    float(cliente.limite_credito or 0),

                "balance":
                    float(cliente.balance or 0),

                "estado_credito":
                    cliente.estado_credito,

                "activo":
                    cliente.activo,

                "empresa_uuid":
                    cliente.empresa_uuid,

                "sync_status":
                    cliente.sync_status,

                "version":
                    cliente.version,

                "sync_cursor":
                    cliente.sync_cursor,

                "created_at":
                    cliente.created_at.isoformat()
                    if cliente.created_at
                    else None,

                "updated_at":
                    cliente.updated_at.isoformat()
                    if cliente.updated_at
                    else None,

                "deleted_at":
                    cliente.deleted_at.isoformat()
                    if cliente.deleted_at
                    else None
            }
            for cliente in clientes
        ],

        "has_more":
            len(clientes) == limit
    }

@app.get("/sync/abonos-clientes/changes")
async def abonos_clientes_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(AbonoCliente).where(
        AbonoCliente.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            AbonoCliente.sync_cursor > cursor
        )

    query = query.order_by(
        AbonoCliente.sync_cursor.asc()
    )

    query = query.limit(limit)

    result = await db.execute(query)

    abonos = result.scalars().all()

    print(
        "SYNC ABONOS CLIENTES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(abonos),
            "primer_cursor": (
                abonos[0].sync_cursor
                if abonos
                else None
            ),
            "ultimo_cursor": (
                abonos[-1].sync_cursor
                if abonos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(abono.id),

                "empresa_uuid": abono.empresa_uuid,

                "cliente_id": str(abono.cliente_id),

                "venta_id": (
                    str(abono.venta_id)
                    if abono.venta_id
                    else None
                ),

                "monto_total": float(
                    abono.monto_total or 0
                ),

                "usuario_id": (
                    str(abono.usuario_id)
                    if abono.usuario_id
                    else None
                ),

                "caja_id": (
                    str(abono.caja_id)
                    if abono.caja_id
                    else None
                ),

                "observacion": abono.observacion,

                "estado": abono.estado,

                "sync_status": abono.sync_status,

                "version": abono.version,

                "sync_cursor": abono.sync_cursor,

                "fecha": (
                    abono.fecha.isoformat()
                    if abono.fecha
                    else None
                ),

                "created_at": (
                    abono.created_at.isoformat()
                    if abono.created_at
                    else None
                ),

                "updated_at": (
                    abono.updated_at.isoformat()
                    if abono.updated_at
                    else None
                )
            }
            for abono in abonos
        ],

        "has_more": len(abonos) == limit
    }
    
@app.get("/sync/suplidores/changes")
async def suplidores_changes(
    authorization: str = Header(None),

    empresa_uuid: str | None = None,
    since: str | None = None,

    db: AsyncSession = Depends(get_db)
):

    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Suplidor).where(
        Suplidor.empresa_uuid == empresa_uuid
    )

    if since:

        since_dt = parser.isoparse(since)

        since_dt = since_dt.replace(
            tzinfo=None
        )

        query = query.where(
            Suplidor.updated_at > since_dt
        )

    q = await db.execute(query)

    suplidores = q.scalars().all()

    if not suplidores:
        return []

    return [
        {
            "id": suplidor.id,
            "empresa_uuid": suplidor.empresa_uuid,
            "numero_suplidor": suplidor.numero_suplidor,
            "nombre": suplidor.nombre,
            "rnc": suplidor.rnc,
            "contacto": suplidor.contacto,
            "correo": suplidor.correo,
            "telefono": suplidor.telefono,
            "direccion": suplidor.direccion,
            "activo": suplidor.activo,
            "created_at":
                suplidor.created_at.isoformat()
                if suplidor.created_at
                else None,
            "updated_at":
                suplidor.updated_at.isoformat()
                if suplidor.updated_at
                else None,
            "deleted_at":
                suplidor.deleted_at.isoformat()
                if suplidor.deleted_at
                else None,
            "sync_status": suplidor.sync_status,
            "sync_cursor": suplidor.sync_cursor,
            "version": suplidor.version
        }
        for suplidor in suplidores
    ]

@app.get("/sync/compras/changes")
async def compras_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Compra).where(
        Compra.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Compra.sync_cursor > cursor
        )

    query = query.order_by(
        Compra.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    compras = result.scalars().all()

    print(
        "SYNC COMPRAS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(compras),
            "primer_cursor": (
                compras[0].sync_cursor
                if compras
                else None
            ),
            "ultimo_cursor": (
                compras[-1].sync_cursor
                if compras
                else None
            )
        }
    )

    resultado = []

    for compra in compras:

        detalle_query = select(
            CompraDetalle
        ).where(
            CompraDetalle.compra_id == compra.id,
            CompraDetalle.empresa_uuid == empresa_uuid
        )

        detalle_q = await db.execute(
            detalle_query
        )

        detalles = detalle_q.scalars().all()

        resultado.append({
            "id": str(compra.id),

            "empresa_uuid":
                compra.empresa_uuid,

            "numero_compra":
                compra.numero_compra,

            "suplidor_id":
                str(compra.suplidor_id)
                if compra.suplidor_id
                else None,

            "usuario_id":
                str(compra.usuario_id)
                if compra.usuario_id
                else None,

            "numero_factura":
                compra.numero_factura,

            "subtotal":
                compra.subtotal,

            "descuento":
                compra.descuento,

            "itbis":
                compra.itbis,

            "total":
                compra.total,

            "created_at":
                compra.created_at.isoformat()
                if compra.created_at
                else None,

            "updated_at":
                compra.updated_at.isoformat()
                if compra.updated_at
                else None,

            "deleted_at":
                compra.deleted_at.isoformat()
                if compra.deleted_at
                else None,

            "sync_status":
                compra.sync_status,

            "version":
                compra.version,

            "sync_cursor":
                compra.sync_cursor,

            "detalles": [
                {
                    "id":
                        str(detalle.id),

                    "empresa_uuid":
                        detalle.empresa_uuid,

                    "compra_id":
                        str(detalle.compra_id),

                    "producto_id":
                        str(detalle.producto_id)
                        if detalle.producto_id
                        else None,

                    "cantidad":
                        detalle.cantidad,

                    "costo_unitario":
                        detalle.costo_unitario,

                    "subtotal":
                        detalle.subtotal,

                    "created_at":
                        detalle.created_at.isoformat()
                        if detalle.created_at
                        else None,

                    "updated_at":
                        detalle.updated_at.isoformat()
                        if detalle.updated_at
                        else None,

                    "sync_status":
                        detalle.sync_status,

                    "version":
                        detalle.version,

                    "sync_cursor":
                        detalle.sync_cursor
                }
                for detalle in detalles
            ]
        })

    return {
        "items": resultado,
        "has_more":
            len(compras) == limit
    }
   
@app.get("/sync/compras-detalles/changes")
async def compras_detalles_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(CompraDetalle).where(
        CompraDetalle.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            CompraDetalle.sync_cursor > cursor
        )

    query = query.order_by(
        CompraDetalle.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    detalles = result.scalars().all()

    print(
        "SYNC COMPRAS DETALLES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(detalles),
            "primer_cursor": (
                detalles[0].sync_cursor
                if detalles
                else None
            ),
            "ultimo_cursor": (
                detalles[-1].sync_cursor
                if detalles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id":
                    str(detalle.id),

                "empresa_uuid":
                    detalle.empresa_uuid,

                "compra_id":
                    str(detalle.compra_id),

                "producto_id":
                    str(detalle.producto_id)
                    if detalle.producto_id
                    else None,

                "cantidad":
                    detalle.cantidad,

                "costo_unitario":
                    detalle.costo_unitario,

                "subtotal":
                    detalle.subtotal,

                "created_at":
                    detalle.created_at.isoformat()
                    if detalle.created_at
                    else None,

                "updated_at":
                    detalle.updated_at.isoformat()
                    if detalle.updated_at
                    else None,

                "sync_status":
                    detalle.sync_status,

                "version":
                    detalle.version,

                "sync_cursor":
                    detalle.sync_cursor
            }
            for detalle in detalles
        ],
        "has_more":
            len(detalles) == limit
    }
    
@app.get("/sync/devoluciones/changes")
async def devoluciones_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Devolucion).where(
        Devolucion.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Devolucion.sync_cursor > cursor
        )

    query = query.order_by(
        Devolucion.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    devoluciones = result.scalars().all()

    print(
        "SYNC DEVOLUCIONES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(devoluciones),
            "primer_cursor": (
                devoluciones[0].sync_cursor
                if devoluciones
                else None
            ),
            "ultimo_cursor": (
                devoluciones[-1].sync_cursor
                if devoluciones
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id":
                    str(d.id),

                "empresa_uuid":
                    d.empresa_uuid,

                "venta_id":
                    str(d.venta_id)
                    if d.venta_id
                    else None,

                "cliente_id":
                    str(d.cliente_id)
                    if d.cliente_id
                    else None,

                "caja":
                    d.caja,

                "ncf":
                    d.ncf,

                "ncf_modificado":
                    d.ncf_modificado,

                "fecha":
                    d.fecha.isoformat()
                    if d.fecha
                    else None,

                "tipo":
                    d.tipo,

                "subtotal":
                    float(d.subtotal or 0),

                "itbis":
                    float(d.itbis or 0),

                "total":
                    float(d.total or 0),

                "motivo":
                    d.motivo,

                "estado":
                    d.estado,

                "usuario_id":
                    str(d.usuario_id)
                    if d.usuario_id
                    else None,

                "sync_status":
                    d.sync_status,

                "sync_cursor":
                    d.sync_cursor,

                "deleted_at":
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None,

                "created_at":
                    d.created_at.isoformat()
                    if d.created_at
                    else None,

                "updated_at":
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
            }
            for d in devoluciones
        ],

        "has_more":
            len(devoluciones) == limit
    }

@app.get("/sync/devolucion-detalles/changes")
async def devolucion_detalles_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(DevolucionDetalle).where(
        DevolucionDetalle.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            DevolucionDetalle.sync_cursor > cursor
        )

    query = query.order_by(
        DevolucionDetalle.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    detalles = result.scalars().all()

    print(
        "SYNC DEVOLUCION DETALLES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(detalles),
            "primer_cursor": (
                detalles[0].sync_cursor
                if detalles
                else None
            ),
            "ultimo_cursor": (
                detalles[-1].sync_cursor
                if detalles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id":
                    str(d.id),

                "empresa_uuid":
                    str(d.empresa_uuid),

                "devolucion_id":
                    str(d.devolucion_id),

                "venta_detalle_id":
                    str(d.venta_detalle_id),

                "producto_id":
                    str(d.producto_id),

                "cantidad":
                    float(d.cantidad or 0),

                "precio_unitario":
                    float(d.precio_unitario or 0),

                "subtotal":
                    float(d.subtotal or 0),

                "itbis":
                    float(d.itbis or 0),

                "total":
                    float(d.total or 0),

                "sync_status":
                    d.sync_status,

                "sync_cursor":
                    d.sync_cursor,

                "deleted_at":
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None,

                "created_at":
                    d.created_at.isoformat()
                    if d.created_at
                    else None,

                "updated_at":
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
            }
            for d in detalles
        ],

        "has_more":
            len(detalles) == limit
    }

"""  """

@app.get("/sync/cotizaciones/changes")
async def cotizaciones_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Cotizacion).where(
        Cotizacion.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Cotizacion.sync_cursor > cursor
        )

    query = query.order_by(
        Cotizacion.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    cotizaciones = result.scalars().all()

    print(
        "SYNC COTIZACIONES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(cotizaciones),
            "primer_cursor": (
                cotizaciones[0].sync_cursor
                if cotizaciones
                else None
            ),
            "ultimo_cursor": (
                cotizaciones[-1].sync_cursor
                if cotizaciones
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(c.id),

                "empresa_uuid":
                    c.empresa_uuid,

                "cliente_id":
                    str(c.cliente_id)
                    if c.cliente_id
                    else None,

                "usuario_id":
                    str(c.usuario_id)
                    if c.usuario_id
                    else None,

                "modificado_por":
                    str(c.modificado_por)
                    if c.modificado_por
                    else None,

                "fecha":
                    c.fecha.isoformat()
                    if c.fecha
                    else None,

                "fecha_vencimiento":
                    c.fecha_vencimiento.isoformat()
                    if c.fecha_vencimiento
                    else None,

                "estado":
                    c.estado,

                "subtotal":
                    float(c.subtotal or 0),

                "descuento":
                    float(c.descuento or 0),

                "impuesto":
                    float(c.impuesto or 0),

                "total":
                    float(c.total or 0),

                "observaciones":
                    c.observaciones,

                "condiciones":
                    c.condiciones,

                "venta_id":
                    str(c.venta_id)
                    if c.venta_id
                    else None,

                "sync_status":
                    c.sync_status,

                "sync_cursor":
                    c.sync_cursor,

                "version":
                    c.version,

                "deleted_at":
                    c.deleted_at.isoformat()
                    if c.deleted_at
                    else None,

                "created_at":
                    c.created_at.isoformat()
                    if c.created_at
                    else None,

                "updated_at":
                    c.updated_at.isoformat()
                    if c.updated_at
                    else None
            }
            for c in cotizaciones
        ],

        "has_more":
            len(cotizaciones) == limit
    }

@app.get("/sync/cotizacion-detalles/changes")
async def cotizacion_detalles_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace(
        "Bearer ",
        ""
    )

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = (
        select(CotizacionDetalle)
        .join(
            Cotizacion,
            Cotizacion.id == CotizacionDetalle.cotizacion_id
        )
        .where(
            Cotizacion.empresa_uuid == empresa_uuid
        )
    )

    if cursor is not None:
        query = query.where(
            CotizacionDetalle.sync_cursor > cursor
        )

    query = query.order_by(
        CotizacionDetalle.sync_cursor.asc()
    )

    query = query.limit(limit)

    result = await db.execute(query)

    detalles = result.scalars().all()

    print(
        "SYNC COTIZACION DETALLES:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(detalles),
            "primer_cursor": (
                detalles[0].sync_cursor
                if detalles
                else None
            ),
            "ultimo_cursor": (
                detalles[-1].sync_cursor
                if detalles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(d.id),
                
                "empresa_uuid": str(d.empresa_uuid),

                "cotizacion_id": str(
                    d.cotizacion_id
                ),

                "producto_id": (
                    str(d.producto_id)
                    if d.producto_id
                    else None
                ),

                "descripcion": d.descripcion,

                "cantidad": float(
                    d.cantidad or 0
                ),

                "precio": float(
                    d.precio or 0
                ),

                "descuento": float(
                    d.descuento or 0
                ),

                "impuesto": float(
                    d.impuesto or 0
                ),

                "total": float(
                    d.total or 0
                ),

                "sync_status": d.sync_status,

                "version": d.version,

                "sync_cursor": d.sync_cursor,

                "deleted_at": (
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None
                ),

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in detalles
        ],

        "has_more": len(detalles) == limit
    }

@app.get("/sync/descuentos/changes")
async def descuentos_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    descuento_id: UUID | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token = authorization.split(" ", 1)[1].strip()

    usuario_actual = await verificar_token(
        token,
        db
    )

    if str(usuario_actual.empresa_uuid) != str(empresa_uuid):
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Descuento).where(
        Descuento.empresa_uuid == empresa_uuid
    )

    if descuento_id is not None:
        query = query.where(
            Descuento.id == descuento_id
        )
    elif cursor is not None:
        query = query.where(
            Descuento.sync_cursor > cursor
        )

    query = query.order_by(
        Descuento.sync_cursor.asc()
    ).limit(limit)

    result = await db.execute(query)

    descuentos = result.scalars().all()

    print(
        "SYNC DESCUENTOS:",
        {
            "empresa_uuid": empresa_uuid,
            "descuento_id": str(descuento_id) if descuento_id else None,
            "cursor_recibido": cursor,
            "cantidad": len(descuentos),
            "primer_cursor": (
                descuentos[0].sync_cursor
                if descuentos
                else None
            ),
            "ultimo_cursor": (
                descuentos[-1].sync_cursor
                if descuentos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(d.id),
                "empresa_uuid": d.empresa_uuid,
                "nombre": d.nombre,
                "tipo": d.tipo,
                "valor": float(d.valor or 0),
                "aplicar_a": d.aplicar_a,
                "usar_condiciones": d.usar_condiciones,
                "operador_condiciones": d.operador_condiciones,
                "fecha_inicio": (
                    d.fecha_inicio.isoformat()
                    if d.fecha_inicio
                    else None
                ),
                "fecha_fin": (
                    d.fecha_fin.isoformat()
                    if d.fecha_fin
                    else None
                ),
                "activo": d.activo,
                "usar_producto_beneficiario": d.usar_producto_beneficiario,
                "aplicar_a_todas_unidades_beneficiario": (
                    d.aplicar_a_todas_unidades_beneficiario
                ),
                "beneficiario_tipo": d.beneficiario_tipo,
                "beneficiario_valor": (
                    float(d.beneficiario_valor)
                    if d.beneficiario_valor is not None
                    else None
                ),
                "se_repite": d.se_repite,
                "sync_status": d.sync_status,
                "sync_cursor": d.sync_cursor,
                "version": d.version,
                "deleted_at": (
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None
                ),
                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),
                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in descuentos
        ],
        "has_more": len(descuentos) == limit
    }
    
@app.get("/sync/descuento-productos/changes")
async def descuento_productos_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    descuento_producto_id: UUID | None = None,
    descuento_id: UUID | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token = authorization.split(" ", 1)[1].strip()

    usuario_actual = await verificar_token(
        token,
        db
    )

    if str(usuario_actual.empresa_uuid) != str(empresa_uuid):
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(DescuentoProducto).where(
        DescuentoProducto.empresa_uuid == empresa_uuid
    )

    if descuento_producto_id is not None:
        query = query.where(
            DescuentoProducto.id == descuento_producto_id
        )
    elif descuento_id is not None:
        query = query.where(
            DescuentoProducto.descuento_id == descuento_id
        )
    elif cursor is not None:
        query = query.where(
            DescuentoProducto.sync_cursor > cursor
        )

    query = query.order_by(
        DescuentoProducto.sync_cursor.asc()
    ).limit(
        max(1, min(limit, 5000))
    )

    result = await db.execute(query)

    relaciones = result.scalars().all()

    print(
        "SYNC DESCUENTO PRODUCTOS:",
        {
            "empresa_uuid": empresa_uuid,
            "descuento_producto_id": (
                str(descuento_producto_id)
                if descuento_producto_id
                else None
            ),
            "descuento_id": (
                str(descuento_id)
                if descuento_id
                else None
            ),
            "cursor_recibido": cursor,
            "cantidad": len(relaciones),
            "primer_cursor": (
                relaciones[0].sync_cursor
                if relaciones
                else None
            ),
            "ultimo_cursor": (
                relaciones[-1].sync_cursor
                if relaciones
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(r.id),

                "empresa_uuid": r.empresa_uuid,

                "descuento_id": str(r.descuento_id),

                "producto_id": str(r.producto_id),

                "sync_status": r.sync_status,

                "sync_cursor": r.sync_cursor,

                "version": r.version,

                "deleted_at": (
                    r.deleted_at.isoformat()
                    if r.deleted_at
                    else None
                ),

                "created_at": (
                    r.created_at.isoformat()
                    if r.created_at
                    else None
                ),

                "updated_at": (
                    r.updated_at.isoformat()
                    if r.updated_at
                    else None
                )
            }
            for r in relaciones
        ],

        "has_more": len(relaciones) == min(
            max(1, min(limit, 5000)),
            5000
        )
    }

@app.get("/sync/descuento-dias/changes")
async def descuento_dias_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    descuento_id: UUID | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token = authorization.split(" ", 1)[1].strip()

    usuario_actual = await verificar_token(
        token,
        db
    )

    if str(usuario_actual.empresa_uuid) != str(empresa_uuid):
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(DescuentoDia).where(
        DescuentoDia.empresa_uuid == empresa_uuid
    )

    if descuento_id is not None:
        query = query.where(
            DescuentoDia.descuento_id == descuento_id
        )
    elif cursor is not None:
        query = query.where(
            DescuentoDia.sync_cursor > cursor
        )

    query = query.order_by(
        DescuentoDia.sync_cursor.asc()
    ).limit(limit)

    result = await db.execute(query)

    dias = result.scalars().all()

    print(
        "SYNC DESCUENTO DIAS:",
        {
            "empresa_uuid": empresa_uuid,
            "descuento_id": (
                str(descuento_id)
                if descuento_id
                else None
            ),
            "cursor_recibido": cursor,
            "cantidad": len(dias),
            "primer_cursor": (
                dias[0].sync_cursor
                if dias
                else None
            ),
            "ultimo_cursor": (
                dias[-1].sync_cursor
                if dias
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(d.id),

                "empresa_uuid": d.empresa_uuid,

                "descuento_id": str(d.descuento_id),

                "dia": d.dia,

                "sync_status": d.sync_status,

                "sync_cursor": d.sync_cursor,

                "version": d.version,

                "deleted_at": (
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None
                ),

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in dias
        ],

        "has_more": len(dias) == limit
    }

@app.get("/sync/descuento-condiciones/changes")
async def descuento_condiciones_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    descuento_condicion_id: UUID | None = None,
    descuento_id: UUID | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token = authorization.split(
        " ",
        1
    )[1].strip()

    usuario_actual = await verificar_token(
        token,
        db
    )

    if str(usuario_actual.empresa_uuid) != str(empresa_uuid):
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    limite = max(1, min(limit, 5000))

    query = select(DescuentoCondicion).where(
        DescuentoCondicion.empresa_uuid == empresa_uuid
    )

    if descuento_condicion_id is not None:
        query = query.where(
            DescuentoCondicion.id == descuento_condicion_id
        )
    elif descuento_id is not None:
        query = query.where(
            DescuentoCondicion.descuento_id == descuento_id
        )
    elif cursor is not None:
        query = query.where(
            DescuentoCondicion.sync_cursor > cursor
        )

    query = query.order_by(
        DescuentoCondicion.sync_cursor.asc()
    ).limit(limite)

    result = await db.execute(query)

    condiciones = result.scalars().all()

    print(
        "SYNC DESCUENTO CONDICIONES:",
        {
            "empresa_uuid": empresa_uuid,
            "descuento_condicion_id": (
                str(descuento_condicion_id)
                if descuento_condicion_id
                else None
            ),
            "descuento_id": (
                str(descuento_id)
                if descuento_id
                else None
            ),
            "cursor_recibido": cursor,
            "cantidad": len(condiciones),
            "primer_cursor": (
                condiciones[0].sync_cursor
                if condiciones
                else None
            ),
            "ultimo_cursor": (
                condiciones[-1].sync_cursor
                if condiciones
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(c.id),

                "empresa_uuid": c.empresa_uuid,

                "descuento_id": str(c.descuento_id),

                "tipo": c.tipo,

                "operador": c.operador,

                "valor_numero": (
                    float(c.valor_numero)
                    if c.valor_numero is not None
                    else None
                ),

                "valor_numero_2": (
                    float(c.valor_numero_2)
                    if c.valor_numero_2 is not None
                    else None
                ),

                "valor_texto": c.valor_texto,

                "valor_texto_2": c.valor_texto_2,

                "producto_id": (
                    str(c.producto_id)
                    if c.producto_id
                    else None
                ),

                "cliente_id": (
                    str(c.cliente_id)
                    if c.cliente_id
                    else None
                ),

                "metodo_pago_id": (
                    str(c.metodo_pago_id)
                    if c.metodo_pago_id
                    else None
                ),

                "sync_status": c.sync_status,

                "sync_cursor": c.sync_cursor,

                "version": c.version,

                "deleted_at": (
                    c.deleted_at.isoformat()
                    if c.deleted_at
                    else None
                ),

                "created_at": (
                    c.created_at.isoformat()
                    if c.created_at
                    else None
                ),

                "updated_at": (
                    c.updated_at.isoformat()
                    if c.updated_at
                    else None
                )
            }
            for c in condiciones
        ],

        "has_more": len(condiciones) == limite
    }

@app.get("/sync/descuento-clientes/changes")
async def descuento_clientes_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    descuento_cliente_id: UUID | None = None,
    descuento_id: UUID | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token = authorization.split(
        " ",
        1
    )[1].strip()

    usuario_actual = await verificar_token(
        token,
        db
    )

    if str(usuario_actual.empresa_uuid) != str(empresa_uuid):
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    limite = max(1, min(limit, 5000))

    query = select(DescuentoCliente).where(
        DescuentoCliente.empresa_uuid == empresa_uuid
    )

    if descuento_cliente_id is not None:
        query = query.where(
            DescuentoCliente.id == descuento_cliente_id
        )
    elif descuento_id is not None:
        query = query.where(
            DescuentoCliente.descuento_id == descuento_id
        )
    elif cursor is not None:
        query = query.where(
            DescuentoCliente.sync_cursor > cursor
        )

    query = query.order_by(
        DescuentoCliente.sync_cursor.asc()
    ).limit(limite)

    result = await db.execute(query)

    relaciones = result.scalars().all()

    print(
        "SYNC DESCUENTO CLIENTES:",
        {
            "empresa_uuid": empresa_uuid,
            "descuento_cliente_id": (
                str(descuento_cliente_id)
                if descuento_cliente_id
                else None
            ),
            "descuento_id": (
                str(descuento_id)
                if descuento_id
                else None
            ),
            "cursor_recibido": cursor,
            "cantidad": len(relaciones),
            "primer_cursor": (
                relaciones[0].sync_cursor
                if relaciones
                else None
            ),
            "ultimo_cursor": (
                relaciones[-1].sync_cursor
                if relaciones
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(r.id),

                "empresa_uuid": r.empresa_uuid,

                "descuento_id": str(r.descuento_id),

                "cliente_id": str(r.cliente_id),

                "sync_status": r.sync_status,

                "sync_cursor": r.sync_cursor,

                "version": r.version,

                "deleted_at": (
                    r.deleted_at.isoformat()
                    if r.deleted_at
                    else None
                ),

                "created_at": (
                    r.created_at.isoformat()
                    if r.created_at
                    else None
                ),

                "updated_at": (
                    r.updated_at.isoformat()
                    if r.updated_at
                    else None
                )
            }
            for r in relaciones
        ],

        "has_more": len(relaciones) == limite
    }


@app.get("/sync/auditorias-inventario/changes")
async def auditorias_inventario_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 5000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace("Bearer ", "")

    usuario_actual = await verificar_token(token, db)

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(AuditoriaInventario).where(
        AuditoriaInventario.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            AuditoriaInventario.sync_cursor > cursor
        )

    query = query.order_by(
        AuditoriaInventario.sync_cursor.asc()
    ).limit(limit)

    result = await db.execute(query)

    auditorias = result.scalars().all()

    print(
        "SYNC AUDITORIAS INVENTARIO:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(auditorias),
            "primer_cursor": (
                auditorias[0].sync_cursor
                if auditorias
                else None
            ),
            "ultimo_cursor": (
                auditorias[-1].sync_cursor
                if auditorias
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(a.id),

                "empresa_uuid": a.empresa_uuid,

                "nombre": a.nombre,
                "tipo": a.tipo,
                "estado": a.estado,

                "fecha_inicio": (
                    a.fecha_inicio.isoformat()
                    if a.fecha_inicio
                    else None
                ),

                "fecha_finalizacion": (
                    a.fecha_finalizacion.isoformat()
                    if a.fecha_finalizacion
                    else None
                ),

                "fecha_programada": (
                    a.fecha_programada.isoformat()
                    if a.fecha_programada
                    else None
                ),

                "usuario_creador": str(
                    a.usuario_creador
                ),

                "observaciones": a.observaciones,

                "total_productos": a.total_productos,
                "productos_contados": a.productos_contados,
                "productos_con_diferencias": a.productos_con_diferencias,

                "sync_status": a.sync_status,
                "version": a.version,
                "sync_cursor": a.sync_cursor,

                "created_at": (
                    a.created_at.isoformat()
                    if a.created_at
                    else None
                ),

                "updated_at": (
                    a.updated_at.isoformat()
                    if a.updated_at
                    else None
                ),

                "deleted_at": (
                    a.deleted_at.isoformat()
                    if a.deleted_at
                    else None
                )
            }
            for a in auditorias
        ],

        "has_more": len(auditorias) == limit
    }

@app.get("/sync/auditorias-inventario-detalles/changes")
async def auditorias_inventario_detalles_changes(
    empresa_uuid: str,
    auditoria_id: UUID | None = None,
    cursor: int | None = None,
    limit: int = 5000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    token = authorization.replace("Bearer ", "")

    usuario_actual = await verificar_token(token, db)

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(AuditoriaInventarioDetalle).where(
        AuditoriaInventarioDetalle.empresa_uuid == empresa_uuid
    )

    if auditoria_id is not None:
        query = query.where(
            AuditoriaInventarioDetalle.auditoria_id == auditoria_id
        )

    if cursor is not None:
        query = query.where(
            AuditoriaInventarioDetalle.sync_cursor > cursor
        )
        
    

    query = query.order_by(
        AuditoriaInventarioDetalle.sync_cursor.asc()
    ).offset(offset).limit(limit)

    result = await db.execute(query)

    detalles = result.scalars().all()

    print(
        "SYNC DETALLES AUDITORIA INVENTARIO:",
        {
            "empresa_uuid": empresa_uuid,
            "auditoria_id": str(auditoria_id) if auditoria_id else None,
            "cursor_recibido": cursor,
            "cantidad": len(detalles),
            "primer_cursor": (
                detalles[0].sync_cursor
                if detalles
                else None
            ),
            "ultimo_cursor": (
                detalles[-1].sync_cursor
                if detalles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(d.id),

                "empresa_uuid": d.empresa_uuid,

                "auditoria_id": str(d.auditoria_id),
                "producto_uuid": str(d.producto_uuid),

                "stock_teorico": float(d.stock_teorico or 0),
                "cantidad_contada": (
                    float(d.cantidad_contada)
                    if d.cantidad_contada is not None
                    else None
                ),

                "diferencia": float(d.diferencia or 0),
                "costo_unitario": float(d.costo_unitario or 0),
                "valor_diferencia": float(d.valor_diferencia or 0),

                "estado": d.estado,
                "requiere_reconteo": d.requiere_reconteo,
                "observacion": d.observacion,

                "sync_status": d.sync_status,
                "version": d.version,
                "sync_cursor": d.sync_cursor,

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in detalles
        ],

        "has_more": len(detalles) == limit
    } 

""" @app.post("/registrar-users")
async def register_user(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):
    try:

        print("PAYLOAD RECIBIDO:", payload)

        nombre = str(
            payload.get("nombre", "")
        ).strip()

        usuario = str(
            payload.get("usuario", "")
        ).strip()

        contraseña = str(
            payload.get("contraseña", "")
        ).strip()

        empresa_uuid = str(
            payload.get("empresa_uuid", "")
        ).strip()

        activo = payload.get(
            "activo",
            True
        )

        permitir_nube = payload.get(
            "permitir_nube",
            False
        )

        roles = payload.get(
            "roles",
            []
        )

        if not isinstance(roles, list):
            raise HTTPException(
                status_code=400,
                detail="Los roles no son válidos"
            )

        if not empresa_uuid:
            raise HTTPException(
                status_code=400,
                detail="Empresa requerida"
            )

        empresa = await db.execute(
            select(Company).where(
                Company.uuid == empresa_uuid
            )
        )

        empresa_obj = empresa.scalar_one_or_none()

        if not empresa_obj:
            raise HTTPException(
                status_code=404,
                detail="La empresa no existe"
            )

        total_users = await db.execute(
            select(func.count(User.id)).where(
                User.empresa_uuid == empresa_uuid
            )
        )

        cantidad_usuarios = (
            total_users.scalar() or 0
        )

        es_primer_usuario = (
            cantidad_usuarios == 0
        )

        print(
            "Cantidad usuarios:",
            cantidad_usuarios
        )

        print(
            "Es primer usuario:",
            es_primer_usuario
        )

        if cantidad_usuarios > 0:

            token = str(
                payload.get("token", "")
            ).strip()

            print(
                "TOKEN:",
                token
            )

            if not token:
                raise HTTPException(
                    status_code=401,
                    detail="Token requerido"
                )

            usuario_actual = await verificar_token(
                token,
                db
            )

            if usuario_actual.empresa_uuid != empresa_uuid:
                raise HTTPException(
                    status_code=403,
                    detail="La empresa no coincide"
                )

        else:

            token_tmp = str(
                payload.get("token_tmp", "")
            ).strip()

            print(
                "TOKEN TEMPORAL:",
                token_tmp
            )

            if not token_tmp:
                raise HTTPException(
                    status_code=401,
                    detail="Token temporal requerido"
                )

            try:

                data = jwt.decode(
                    token_tmp,
                    JWT_SECRET,
                    algorithms=[JWT_ALGORITHM]
                )

                print(
                    "JWT TEMPORAL:",
                    data
                )

                if data.get(
                    "empresa_uuid"
                ) != empresa_uuid:

                    raise HTTPException(
                        status_code=403,
                        detail="La empresa no coincide"
                    )

            except HTTPException:
                raise

            except Exception as e:

                print(
                    "JWT ERROR:",
                    e
                )

                raise HTTPException(
                    status_code=401,
                    detail="Token temporal inválido"
                )

        if not nombre:
            raise HTTPException(
                status_code=400,
                detail="Nombre requerido"
            )

        if not usuario:
            raise HTTPException(
                status_code=400,
                detail="Usuario requerido"
            )

        if not contraseña:
            raise HTTPException(
                status_code=400,
                detail="Contraseña requerida"
            )

        existe_usuario = await db.execute(
            select(User).where(
                User.empresa_uuid == empresa_uuid,
                User.usuario == usuario
            )
        )

        if existe_usuario.scalar_one_or_none():
            raise HTTPException(
                status_code=400,
                detail="El usuario ya existe"
            )

        roles_ids = []

        for rol_id in roles:

            try:
                rol_uuid = UUID(
                    str(rol_id)
                )

            except Exception:
                raise HTTPException(
                    status_code=400,
                    detail=f"Rol inválido: {rol_id}"
                )

            if rol_uuid not in roles_ids:
                roles_ids.append(
                    rol_uuid
                )

        roles_obj = []

        if roles_ids:

            roles_result = await db.execute(
                select(Role).where(
                    Role.id.in_(roles_ids),
                    Role.empresa_uuid == empresa_uuid,
                    Role.deleted_at.is_(None)
                )
            )

            roles_obj = roles_result.scalars().all()

            roles_encontrados = {
                rol.id
                for rol in roles_obj
            }

            roles_faltantes = [
                str(rol_id)
                for rol_id in roles_ids
                if rol_id not in roles_encontrados
            ]

            if roles_faltantes:

                raise HTTPException(
                    status_code=404,
                    detail=(
                        "Uno o más roles no existen "
                        "o no pertenecen a la empresa: "
                        + ", ".join(roles_faltantes)
                    )
                )

        while True:

            codigo = str(
                random.randint(
                    10000,
                    99999
                )
            )

            existe_codigo = await db.execute(
                select(User).where(
                    User.empresa_uuid == empresa_uuid,
                    User.codigo == codigo
                )
            )

            if not existe_codigo.scalar_one_or_none():
                break

        password_hash = pwd_context.hash(
            contraseña
        )

        nuevo_usuario = User(
            empresa_uuid=empresa_uuid,
            nombre=nombre,
            usuario=usuario,
            password_hash=password_hash,
            codigo=codigo,
            activo=activo,
            permitir_nube=permitir_nube,
            sync_status="synced",
            version=1
        )

        db.add(
            nuevo_usuario
        )

        await db.flush()

        usuario_roles_creados = []

        for rol in roles_obj:

            q = await db.execute(
                select(UsuarioRol).where(
                    UsuarioRol.usuario_id == nuevo_usuario.id,
                    UsuarioRol.rol_id == rol.id,
                    UsuarioRol.empresa_uuid == empresa_uuid
                )
            )

            usuario_rol = (
                q.scalar_one_or_none()
            )

            if not usuario_rol:

                usuario_rol = UsuarioRol(
                    usuario_id=nuevo_usuario.id,
                    rol_id=rol.id,
                    empresa_uuid=empresa_uuid,
                    version=1,
                    sync_status="synced",
                    deleted_at=None
                )

                db.add(
                    usuario_rol
                )

                await db.flush()

            else:

                usuario_rol.deleted_at = None
                usuario_rol.sync_status = "synced"
                usuario_rol.version = (
                    usuario_rol.version + 1
                )
                usuario_rol.updated_at = (
                    datetime.now(timezone.utc)
                )

                await db.flush()

            usuario_roles_creados.append(
                {
                    "usuario_id": str(
                        nuevo_usuario.id
                    ),
                    "rol_id": str(
                        rol.id
                    ),
                    "empresa_uuid": empresa_uuid,
                    "version": usuario_rol.version
                }
            )

        await db.commit()

        eventos_ws = []

        if not es_primer_usuario:

            eventos_ws.append({
                "tipo": "usuario_actualizado",
                "accion": "crear_usuario",
                "empresa_uuid": str(empresa_uuid),
                "usuario_id": str(nuevo_usuario.id),
                "sync_cursor": usuario_rol.sync_cursor
                "version": nuevo_usuario.version
            })

        await db.refresh(nuevo_usuario)

        for evento in eventos_ws:
            await enviar_evento(
                evento["empresa_uuid"],
                evento
            )

        return {
            "ok": True,
            "id": str(
                nuevo_usuario.id
            ),
            "empresa_uuid": (
                nuevo_usuario.empresa_uuid
            ),
            "nombre": (
                nuevo_usuario.nombre
            ),
            "usuario": (
                nuevo_usuario.usuario
            ),
            "codigo": (
                nuevo_usuario.codigo
            ),
            "activo": (
                nuevo_usuario.activo
            ),
            "permitir_nube": (
                nuevo_usuario.permitir_nube
            ),
            "sync_status": (
                nuevo_usuario.sync_status
            ),
            "version": (
                nuevo_usuario.version
            ),
            "created_at": (
                nuevo_usuario.created_at.isoformat()
                if nuevo_usuario.created_at
                else None
            ),
            "updated_at": (
                nuevo_usuario.updated_at.isoformat()
                if nuevo_usuario.updated_at
                else None
            ),
            "primer_usuario": (
                es_primer_usuario
            ),
            "roles": [
                {
                    "id": str(
                        rol.id
                    ),
                    "nombre": (
                        rol.nombre
                    ),
                    "nivel": (
                        rol.nivel
                    ),
                    "descripcion": (
                        rol.descripcion
                    )
                }
                for rol in roles_obj
            ],
            "usuario_roles": (
                usuario_roles_creados
            )
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception as e:

        await db.rollback()

        print(
            "ERROR REGISTER USERs:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=str(e)
        )
     """     
     
@app.post("/registrar-users")
async def register_user(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):
    try:

        print(
            "PAYLOAD RECIBIDO:",
            payload
        )

        nombre = str(
            payload.get(
                "nombre",
                ""
            )
        ).strip()

        usuario = str(
            payload.get(
                "usuario",
                ""
            )
        ).strip()

        contraseña = str(
            payload.get(
                "contraseña",
                ""
            )
        ).strip()

        empresa_uuid = str(
            payload.get(
                "empresa_uuid",
                ""
            )
        ).strip()

        activo = payload.get(
            "activo",
            True
        )

        permitir_nube = payload.get(
            "permitir_nube",
            False
        )

        roles = payload.get(
            "roles",
            []
        )

        if not isinstance(
            roles,
            list
        ):
            raise HTTPException(
                status_code=400,
                detail="Los roles no son válidos"
            )

        roles = list(roles)

        if not empresa_uuid:
            raise HTTPException(
                status_code=400,
                detail="Empresa requerida"
            )

        empresa = await db.execute(
            select(Company).where(
                Company.uuid == empresa_uuid
            )
        )

        empresa_obj = (
            empresa.scalar_one_or_none()
        )

        if not empresa_obj:
            raise HTTPException(
                status_code=404,
                detail="La empresa no existe"
            )

        total_users = await db.execute(
            select(
                func.count(User.id)
            ).where(
                User.empresa_uuid ==
                empresa_uuid
            )
        )

        cantidad_usuarios = (
            total_users.scalar() or 0
        )

        es_primer_usuario = (
            cantidad_usuarios == 0
        )

        print(
            "Cantidad usuarios:",
            cantidad_usuarios
        )

        print(
            "Es primer usuario:",
            es_primer_usuario
        )

        if cantidad_usuarios > 0:

            token = str(
                payload.get(
                    "token",
                    ""
                )
            ).strip()

            print(
                "TOKEN:",
                token
            )

            if not token:
                raise HTTPException(
                    status_code=401,
                    detail="Token requerido"
                )

            usuario_actual = (
                await verificar_token(
                    token,
                    db
                )
            )

            if (
                usuario_actual.empresa_uuid
                != empresa_uuid
            ):
                raise HTTPException(
                    status_code=403,
                    detail="La empresa no coincide"
                )

        else:

            token_tmp = str(
                payload.get(
                    "token_tmp",
                    ""
                )
            ).strip()

            print(
                "TOKEN TEMPORAL:",
                token_tmp
            )

            if not token_tmp:
                raise HTTPException(
                    status_code=401,
                    detail="Token temporal requerido"
                )

            try:

                data = jwt.decode(
                    token_tmp,
                    JWT_SECRET,
                    algorithms=[
                        JWT_ALGORITHM
                    ]
                )

                print(
                    "JWT TEMPORAL:",
                    data
                )

                if (
                    data.get(
                        "empresa_uuid"
                    )
                    != empresa_uuid
                ):
                    raise HTTPException(
                        status_code=403,
                        detail="La empresa no coincide"
                    )

            except HTTPException:
                raise

            except Exception as e:

                print(
                    "JWT ERROR:",
                    e
                )

                raise HTTPException(
                    status_code=401,
                    detail="Token temporal inválido"
                )

        if not nombre:
            raise HTTPException(
                status_code=400,
                detail="Nombre requerido"
            )

        if not usuario:
            raise HTTPException(
                status_code=400,
                detail="Usuario requerido"
            )

        if not contraseña:
            raise HTTPException(
                status_code=400,
                detail="Contraseña requerida"
            )

        existe_usuario_result = await db.execute(
            select(User).where(
                User.empresa_uuid ==
                empresa_uuid,
                User.usuario ==
                usuario
            )
        )

        usuario_existente = (
            existe_usuario_result
            .scalar_one_or_none()
        )

        usuario_restaurado = False

        if usuario_existente:

            if (
                usuario_existente.deleted_at
                is None
            ):
                raise HTTPException(
                    status_code=400,
                    detail="El usuario ya existe"
                )

            print(
                "RESTAURANDO USUARIO:",
                usuario_existente.id
            )

            usuario_restaurado = True

            usuario_existente.nombre = (
                nombre
            )

            usuario_existente.usuario = (
                usuario
            )

            usuario_existente.activo = (
                activo
            )

            usuario_existente.permitir_nube = (
                permitir_nube
            )

            usuario_existente.password_hash = (
                pwd_context.hash(
                    contraseña
                )
            )

            usuario_existente.deleted_at = None

            usuario_existente.sync_status = (
                "synced"
            )

            usuario_existente.version = (
                usuario_existente.version or 0
            ) + 1

            usuario_existente.updated_at = datetime.now(
                timezone.utc
            )

            sync_cursor = await obtener_siguiente_usuarios_cursor(
                db,
                empresa_uuid
            )

            usuario_existente.sync_cursor = sync_cursor

            nuevo_usuario = usuario_existente

        else:

            while True:

                codigo = str(
                    random.randint(
                        10000,
                        99999
                    )
                )

                existe_codigo = await db.execute(
                    select(User).where(
                        User.empresa_uuid ==
                        empresa_uuid,
                        User.codigo ==
                        codigo
                    )
                )

                if not (
                    existe_codigo
                    .scalar_one_or_none()
                ):
                    break

            password_hash = (
                pwd_context.hash(
                    contraseña
                )
            )

            sync_cursor = await obtener_siguiente_usuarios_cursor(
                db,
                empresa_uuid
            )

            nuevo_usuario = User(
                empresa_uuid=empresa_uuid,
                nombre=nombre,
                usuario=usuario,
                password_hash=password_hash,
                codigo=codigo,
                activo=activo,
                permitir_nube=permitir_nube,
                sync_status="synced",
                version=1,
                sync_cursor=sync_cursor
            )

            db.add(nuevo_usuario)

        await db.flush()

        if es_primer_usuario:

            print(
                "PRIMER USUARIO: BUSCANDO ROL ADMINISTRADOR"
            )

            rol_admin_result = await db.execute(
                select(Rol).where(
                    Rol.empresa_uuid ==
                    empresa_uuid,
                    Rol.nombre ==
                    "Administrador",
                    Rol.deleted_at.is_(None)
                )
            )

            rol_admin = (
                rol_admin_result
                .scalar_one_or_none()
            )

            if not rol_admin:

                print(
                    "ROL ADMINISTRADOR NO EXISTE: CREANDO"
                )

                sync_cursor = await obtener_siguiente_roles_cursor(
                    db,
                    empresa_uuid
                )

                rol_admin = Rol(
                    empresa_uuid=empresa_uuid,
                    nombre="Administrador",
                    descripcion="Acceso total",
                    nivel=1,
                    sync_status="synced",
                    version=1,
                    sync_cursor=sync_cursor
                )

                db.add(
                    rol_admin
                )

                await db.flush()

                print(
                    "ROL ADMINISTRADOR CREADO:",
                    rol_admin.id
                )

            else:

                print(
                    "ROL ADMINISTRADOR ENCONTRADO:",
                    rol_admin.id
                )

            rol_admin_id = rol_admin.id

            ya_tiene_admin = False

            for rol_id in roles:

                try:
                    if (
                        UUID(str(rol_id))
                        == rol_admin_id
                    ):
                        ya_tiene_admin = True
                        break
                except Exception:
                    continue

            if not ya_tiene_admin:

                roles.append(
                    rol_admin_id
                )

                print(
                    "ADMINISTRADOR AGREGADO A ROLES:",
                    rol_admin_id
                )

        roles_ids = []

        for rol_id in roles:

            try:

                rol_uuid = UUID(
                    str(rol_id)
                )

            except Exception:

                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"Rol inválido: "
                        f"{rol_id}"
                    )
                )

            if (
                rol_uuid
                not in roles_ids
            ):
                roles_ids.append(
                    rol_uuid
                )

        print(
            "ROLES IDS FINALES:",
            [
                str(rol_id)
                for rol_id in roles_ids
            ]
        )

        roles_obj = []

        if roles_ids:

            roles_result = await db.execute(
                select(Rol).where(
                    Rol.id.in_(
                        roles_ids
                    ),
                    Rol.empresa_uuid ==
                    empresa_uuid,
                    Rol.deleted_at.is_(None)
                )
            )

            roles_obj = (
                roles_result
                .scalars()
                .all()
            )

            roles_encontrados = {
                rol.id
                for rol in roles_obj
            }

            roles_faltantes = [
                str(rol_id)
                for rol_id in roles_ids
                if rol_id
                not in roles_encontrados
            ]

            if roles_faltantes:

                raise HTTPException(
                    status_code=404,
                    detail=(
                        "Uno o más roles no "
                        "existen o no pertenecen "
                        "a la empresa: "
                        + ", ".join(
                            roles_faltantes
                        )
                    )
                )

        print(
            "ROLES OBJ FINALES:",
            [
                {
                    "id": str(rol.id),
                    "nombre": rol.nombre
                }
                for rol in roles_obj
            ]
        )

        usuario_roles_creados = []

        for rol in roles_obj:

            q = await db.execute(
                select(
                    UsuarioRol
                ).where(
                    UsuarioRol.usuario_id ==
                    nuevo_usuario.id,
                    UsuarioRol.rol_id ==
                    rol.id,
                    UsuarioRol.empresa_uuid ==
                    empresa_uuid
                )
            )

            usuario_rol = (
                q.scalar_one_or_none()
            )

            if not usuario_rol:

                sync_cursor = await obtener_siguiente_usuario_roles_cursor(
                    db,
                    empresa_uuid
                )

                usuario_rol = UsuarioRol(
                    usuario_id=nuevo_usuario.id,
                    rol_id=rol.id,
                    empresa_uuid=empresa_uuid,
                    version=1,
                    sync_cursor=sync_cursor,
                    sync_status="synced",
                    deleted_at=None
                )

                db.add(
                    usuario_rol
                )

                await db.flush()

                print(
                    "USUARIO_ROL CREADO:",
                    {
                        "usuario_id":
                            str(
                                nuevo_usuario.id
                            ),
                        "rol_id":
                            str(
                                rol.id
                            ),
                        "rol":
                            rol.nombre
                    }
                )

            else:

                sync_cursor = await obtener_siguiente_usuario_roles_cursor(
                    db,
                    empresa_uuid
                )

                usuario_rol.deleted_at = None

                usuario_rol.sync_status = "synced"

                usuario_rol.version = (
                    usuario_rol.version or 0
                ) + 1

                usuario_rol.sync_cursor = sync_cursor

                usuario_rol.updated_at = (
                    datetime.now(
                        timezone.utc
                    )
                )

                await db.flush()


            usuario_roles_creados.append(
                {
                    "usuario_id": str(
                        nuevo_usuario.id
                    ),
                    "rol_id": str(
                        rol.id
                    ),
                    "empresa_uuid":
                        empresa_uuid,
                    "sync_cursor":
                        usuario_rol.sync_cursor,
                    "version":
                        usuario_rol.version
                }
            )

        roles_ids_set = {
            rol.id
            for rol in roles_obj
        }

        roles_usuario_result = (
            await db.execute(
                select(
                    UsuarioRol
                ).where(
                    UsuarioRol.usuario_id ==
                    nuevo_usuario.id,
                    UsuarioRol.empresa_uuid ==
                    empresa_uuid,
                    UsuarioRol.deleted_at.is_(None)
                )
            )
        )

        roles_usuario_actuales = (
            roles_usuario_result
            .scalars()
            .all()
        )

        for usuario_rol_actual in roles_usuario_actuales:

            if (
                usuario_rol_actual.rol_id
                not in roles_ids_set
            ):

                sync_cursor = await obtener_siguiente_usuario_roles_cursor(
                    db,
                    empresa_uuid
                )

                usuario_rol_actual.deleted_at = (
                    datetime.now(
                        timezone.utc
                    )
                )

                usuario_rol_actual.sync_status = (
                    "deleted"
                )

                usuario_rol_actual.version = (
                    usuario_rol_actual.version or 0
                ) + 1

                usuario_rol_actual.sync_cursor = (
                    sync_cursor
                )

                usuario_rol_actual.updated_at = (
                    datetime.now(
                        timezone.utc
                    )
                )

                await db.flush()
        
        await db.commit()

        eventos_ws = []

        if not es_primer_usuario:

            eventos_ws.append(
                {
                    "tipo":
                        "usuario_actualizado",

                    "accion": (
                        "restaurar_usuario"
                        if usuario_restaurado
                        else "crear_usuario"
                    ),

                    "empresa_uuid":
                        str(
                            empresa_uuid
                        ),

                    "usuario_id":
                        str(
                            nuevo_usuario.id
                        ),

                    "version":
                        nuevo_usuario.version
                }
            )

        await db.refresh(
            nuevo_usuario
        )

        for evento in eventos_ws:

            await enviar_evento(
                evento[
                    "empresa_uuid"
                ],
                evento
            )

        return {
            "ok": True,

            "id": str(
                nuevo_usuario.id
            ),

            "empresa_uuid":
                nuevo_usuario.empresa_uuid,

            "nombre":
                nuevo_usuario.nombre,

            "usuario":
                nuevo_usuario.usuario,

            "codigo":
                nuevo_usuario.codigo,

            "activo":
                nuevo_usuario.activo,

            "permitir_nube":
                nuevo_usuario.permitir_nube,

            "sync_status":
                nuevo_usuario.sync_status,

            "version":
                nuevo_usuario.version,
                
            "sync_cursor":
                nuevo_usuario.sync_cursor,

            "created_at": (
                nuevo_usuario.created_at.isoformat()
                if nuevo_usuario.created_at
                else None
            ),

            "updated_at": (
                nuevo_usuario.updated_at.isoformat()
                if nuevo_usuario.updated_at
                else None
            ),

            "primer_usuario":
                es_primer_usuario,

            "restaurado":
                usuario_restaurado,

            "roles": [
                {
                    "id": str(
                        rol.id
                    ),
                    "nombre":
                        rol.nombre,
                    "nivel":
                        rol.nivel,
                    "descripcion":
                        rol.descripcion
                }
                for rol in roles_obj
            ],

            "usuario_roles":
                usuario_roles_creados
        }

    except HTTPException:

        await db.rollback()
        raise

    except Exception as e:

        await db.rollback()

        print(
            "ERROR REGISTER USERS:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail=str(e)
        )      
        
        
@app.post("/login-user")
async def login_user(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):

    usuario = str(
        payload.get("usuario", "")
    ).strip()

    contraseña = str(
        payload.get("password", "")
    ).strip()

    empresa_uuid = str(
        payload.get(
            "empresa_uuid",
            ""
        )
    ).strip()

    result = await db.execute(
        select(User).where(
            User.empresa_uuid == empresa_uuid,
            User.usuario == usuario,
            User.activo == True
        )
    )

    user = result.scalar_one_or_none()

    if not user:

        raise HTTPException(
            status_code=401,
            detail="Usuario o contraseña incorrectos"
        )

    if not pwd_context.verify(
        contraseña,
        user.password_hash
    ):

        raise HTTPException(
            status_code=401,
            detail="Usuario o contraseña incorrectos"
        )

    token = jwt.encode(
        {
            "user_id": str(user.id),
            "empresa_uuid": user.empresa_uuid,
            "usuario": user.usuario,
            "exp": datetime.now(timezone.utc) + timedelta(days=30)
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )

    return {
        "ok": True,
        "token": token,
        "id": str(user.id),
        "empresa_uuid": user.empresa_uuid,
        "nombre": user.nombre,
        "usuario": user.usuario,
        "codigo": user.codigo,
        "activo": user.activo,
        "permitir_nube": user.permitir_nube
    }
    
@app.post("/verify-password")
async def verify_password(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):
    usuario = str(
        payload.get("usuario", "")
    ).strip()

    password = str(
        payload.get("password", "")
    ).strip()

    empresa_uuid = str(
        payload.get(
            "empresa_uuid",
            ""
        )
    ).strip()

    result = await db.execute(
        select(User).where(
            User.empresa_uuid == empresa_uuid,
            User.usuario == usuario
        )
    )

    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Usuario no encontrado"
        )

    if not pwd_context.verify(
        password,
        user.password_hash
    ):
        raise HTTPException(
            status_code=401,
            detail="Contraseña incorrecta"
        )

    return {
        "ok": True
    }
    

@app.post("/empresa/dispositivo/solicitar")
async def solicitar_dispositivo(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):

    empresa_uuid = payload["empresa_uuid"]
    dispositivo_uuid = payload["dispositivo_uuid"]
    nombre_dispositivo = payload["nombre_dispositivo"]

    q = await db.execute(
        select(EmpresaDispositivo).where(
            EmpresaDispositivo.empresa_uuid == empresa_uuid,
            EmpresaDispositivo.dispositivo_uuid == dispositivo_uuid
        )
    )

    dispositivo = q.scalar_one_or_none()

    if dispositivo:

        return {
            "ok": True,
            "estado": dispositivo.estado
        }

    q = await db.execute(
        select(Company).where(
            Company.uuid == empresa_uuid
        )
    )

    empresa = q.scalar_one_or_none()

    if not empresa:

        raise HTTPException(
            status_code=404,
            detail="Empresa no encontrada"
        )

    dispositivo = EmpresaDispositivo(
        empresa_uuid=empresa_uuid,
        dispositivo_uuid=dispositivo_uuid,
        nombre_dispositivo=nombre_dispositivo,
        estado="PENDIENTE"
    )

    db.add(dispositivo)

    await db.commit()

    await db.refresh(dispositivo)

    q = await db.execute(
        select(User).where(
            User.empresa_uuid == empresa_uuid,
            User.activo == True,
            User.permitir_nube == True
        )
    )

    admins = q.scalars().all()

    aprobar_url = (
    f"https://api.factuplus.com.do/"
    f"empresa/dispositivo/aprobar/"
    f"{dispositivo.id}"
)
    rechazar_url = (
        f"https://api.factuplus.com/"
        f"empresa/dispositivo/rechazar/"
        f"{dispositivo.id}"
    )

    for admin in admins:

        try:

            enviar_correo_aprobacion_dispositivo(
                admin.correo,
                nombre_dispositivo,
                empresa.nombre,
                aprobar_url,
                rechazar_url
            )

        except Exception as e:

            print(
                f"Error enviando correo a "
                f"{admin.correo}: {e}"
            )

    return {
        "ok": True,
        "estado": "PENDIENTE",
        "mensaje": (
            "Solicitud enviada. "
            "Esperando aprobación."
        )
    }   
@app.get("/empresa/dispositivo/estado")
async def verificar_estado(
    empresa_uuid: str,
    dispositivo_uuid: str,
    db: AsyncSession = Depends(get_db)
):

    q = await db.execute(
        text("""
            SELECT estado
            FROM empresa_dispositivos
            WHERE empresa_uuid = :empresa_uuid
            AND dispositivo_uuid = :dispositivo_uuid
        """),
        {
            "empresa_uuid": empresa_uuid,
            "dispositivo_uuid": dispositivo_uuid
        }
    )

    row = q.mappings().first()

    if not row:

        return {
            "estado": "NO_EXISTE"
        }

    return {
        "estado": row["estado"]
    }
    

    
@app.get("/empresa/restaurar/{empresa_uuid}")
async def restaurar_empresa(
    empresa_uuid: str,
    db: AsyncSession = Depends(get_db)
):

    empresa = (
        await db.execute(
            select(Company).where(
                Company.uuid == empresa_uuid
            )
        )
    ).scalar_one_or_none()

    if not empresa:
        raise HTTPException(
            status_code=404,
            detail="Empresa no encontrada"
        )

    usuarios = (
        await db.execute(
            select(User).where(
                User.empresa_uuid == empresa_uuid
            )
        )
    ).scalars().all()

    roles = (
        await db.execute(
            select(Rol).where(
                Rol.empresa_uuid == empresa_uuid
            )
        )
    ).scalars().all()

    rol_permisos = (
        await db.execute(
            select(RolPermiso).where(
                RolPermiso.empresa_uuid == empresa_uuid
            )
        )
    ).scalars().all()
    
    usuario_roles = (
        await db.execute(
            select(UsuarioRol).where(
                UsuarioRol.empresa_uuid == empresa_uuid
            )
        )
    ).scalars().all()
    
    token_tmp = jwt.encode(
        {
            "empresa_uuid": empresa.uuid,
            "tipo": "restore",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=30)
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )

    return {
        "empresa": {
            "uuid": empresa.uuid,
            "nombre": empresa.nombre,
            "rnc": empresa.rnc,
            "telefono": empresa.telefono,
            "direccion": empresa.direccion,
            "ncf": empresa.ncf
        },
        "usuarios": [
            {
                "id": str(u.id),
                "empresa_uuid": u.empresa_uuid,
                "nombre": u.nombre,
                "usuario": u.usuario,
                "codigo": u.codigo,
                "activo": u.activo,
                "permitir_nube": u.permitir_nube,
                "sync_status": u.sync_status,
                "version": u.version,
                "created_at": u.created_at.isoformat() if u.created_at else None,
                "updated_at": u.updated_at.isoformat() if u.updated_at else None
            }
            for u in usuarios
        ],
        "roles": [
            {
                "id": str(r.id),
                "empresa_uuid": r.empresa_uuid,
                "nombre": r.nombre,
                "descripcion": r.descripcion,
                "sync_status": r.sync_status,
                "version": r.version,
                "sync_cursor": r.sync_cursor,
                "created_at": r.created_at.isoformat() if r.created_at else None,
                "updated_at": r.updated_at.isoformat() if r.updated_at else None,
                "deleted_at": r.deleted_at.isoformat() if r.deleted_at else None
            }
            for r in roles
        ],
        "rol_permisos": [
            {
                "empresa_uuid": rp.empresa_uuid,
                "rol_id": str(rp.rol_id),
                "permiso_id": str(rp.permiso_id),
                "sync_status": rp.sync_status,
                "version": rp.version,
                "created_at": rp.created_at.isoformat() if rp.created_at else None,
                "updated_at": rp.updated_at.isoformat() if rp.updated_at else None,
                "deleted_at": rp.deleted_at.isoformat() if rp.deleted_at else None
            }
            for rp in rol_permisos
        ],
        "usuario_roles": [
            {
                "empresa_uuid": ur.empresa_uuid,
                "usuario_id": str(ur.usuario_id),
                "rol_id": str(ur.rol_id),
                "sync_status": ur.sync_status,
                "version": ur.version,
                "sync_cursor": ur.sync_cursor,
                "created_at": ur.created_at.isoformat() if ur.created_at else None,
                "updated_at": ur.updated_at.isoformat() if ur.updated_at else None,
                "deleted_at": ur.deleted_at.isoformat() if ur.deleted_at else None
            }
            for ur in usuario_roles
        ],
        "token_tmp": token_tmp
    }    

from fastapi.responses import HTMLResponse

@app.get(
    "/empresa/dispositivo/aprobar/{id}"
)
async def aprobar_dispositivo(
    id: int,
    db: AsyncSession = Depends(get_db)
):

    await db.execute(
        text("""
            UPDATE empresa_dispositivos
            SET
                estado = 'APROBADO',
                fecha_aprobacion = NOW()
            WHERE id = :id
        """),
        {
            "id": id
        }
    )

    await db.commit()

    return HTMLResponse("""
        <h2>
            Dispositivo aprobado correctamente
        </h2>
    """)
    
@app.get(
    "/empresa/dispositivo/rechazar/{id}"
)
async def rechazar_dispositivo(
    id: int,
    db: AsyncSession = Depends(get_db)
):

    await db.execute(
        text("""
            UPDATE empresa_dispositivos
            SET estado = 'RECHAZADO'
            WHERE id = :id
        """),
        {
            "id": id
        }
    )

    await db.commit()

    return HTMLResponse("""
        <h2>
            Solicitud rechazada
        </h2>
    """)
    
def enviar_correo_aprobacion_dispositivo(
    destinatario: str,
    nombre_dispositivo: str,
    empresa_nombre: str,
    aprobar_url: str,
    rechazar_url: str
):

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
    <meta charset="utf-8">
    </head>

    <body style="
        margin:0;
        padding:0;
        background:#f4f6f9;
        font-family:Arial,Helvetica,sans-serif;
    ">

    <table width="100%" cellpadding="0" cellspacing="0">
    <tr>
    <td align="center" style="padding:40px 20px;">

    <table width="650" cellpadding="0" cellspacing="0" style="
        background:white;
        border-radius:12px;
        overflow:hidden;
        box-shadow:0 5px 20px rgba(0,0,0,.08);
    ">

    <tr>
    <td style="
        background:#0d6efd;
        color:white;
        text-align:center;
        padding:30px;
    ">
        <h1 style="margin:0;">
            FactuPlus
        </h1>

        <p style="
            margin-top:10px;
            opacity:.9;
        ">
            Solicitud de Vinculación de Dispositivo
        </p>
    </td>
    </tr>

    <tr>
    <td style="padding:35px;">

        <h2 style="
            color:#212529;
            margin-top:0;
        ">
            Nuevo dispositivo solicitando acceso
        </h2>

        <p style="
            color:#495057;
            font-size:15px;
            line-height:1.7;
        ">
            Se ha detectado una nueva solicitud para vincular un
            dispositivo a la empresa:
        </p>

        <div style="
            background:#f8f9fa;
            border-left:5px solid #0d6efd;
            padding:20px;
            border-radius:8px;
            margin:20px 0;
        ">
            <p style="margin:0;">
                <strong>Empresa:</strong>
                {empresa_nombre}
            </p>

            <p style="
                margin-top:10px;
                margin-bottom:0;
            ">
                <strong>Dispositivo:</strong>
                {nombre_dispositivo}
            </p>
        </div>

        <p style="
            color:#6c757d;
            margin-bottom:30px;
        ">
            Si reconoces este dispositivo, puedes aprobarlo.
            En caso contrario, rechaza la solicitud.
        </p>

        <table width="100%">
        <tr>

        <td align="center">
            <a href="{aprobar_url}"
            style="
                display:inline-block;
                background:#198754;
                color:white;
                text-decoration:none;
                padding:14px 28px;
                border-radius:8px;
                font-weight:bold;
                font-size:15px;
            ">
                ✅ Aprobar Dispositivo
            </a>
        </td>

        <td align="center">
            <a href="{rechazar_url}"
            style="
                display:inline-block;
                background:#dc3545;
                color:white;
                text-decoration:none;
                padding:14px 28px;
                border-radius:8px;
                font-weight:bold;
                font-size:15px;
            ">
                ❌ Rechazar Dispositivo
            </a>
        </td>

        </tr>
        </table>

        <hr style="
            margin:35px 0;
            border:none;
            border-top:1px solid #e9ecef;
        ">

        <p style="
            color:#6c757d;
            font-size:13px;
            line-height:1.6;
        ">
            Por motivos de seguridad, solo aprueba dispositivos
            que pertenezcan a tu empresa.
        </p>

    </td>
    </tr>

    <tr>
    <td style="
        background:#f8f9fa;
        text-align:center;
        padding:20px;
        color:#6c757d;
        font-size:12px;
    ">
        © FactuPlus • Sistema de Facturación y Gestión Empresarial
    </td>
    </tr>

    </table>

    </td>
    </tr>
    </table>

    </body>
    </html>
    """

    msg = EmailMessage()

    msg["Subject"] = (
        "FactuPlus - Solicitud de acceso"
    )

    msg["From"] = EMAIL_FROM

    msg["To"] = destinatario

    msg.set_content(
        f"""
        Dispositivo:
        {nombre_dispositivo}

        Aprobar:
        {aprobar_url}

        Rechazar:
        {rechazar_url}
        """
    )

    msg.add_alternative(
        html,
        subtype="html"
    )

    with smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT
    ) as smtp:

        smtp.login(
            SMTP_USER,
            SMTP_APP_PASSWORD
        )

        smtp.send_message(msg)

    return True
    
""" WEB PAGINA WEB """

class ListaEsperaCreate(BaseModel):
    empresa: str
    nombre: str
    correo: str
    telefono: str

@app.post("/lista-espera")
async def registrar_lista_espera(
    body: ListaEsperaCreate,
    db: AsyncSession = Depends(get_db)
):

    existe = await db.scalar(
        select(ListaEspera).where(
            ListaEspera.correo == body.correo
        )
    )

    if existe:
        raise HTTPException(
            status_code=400,
            detail="Este correo ya está registrado en la lista de espera."
        )

    registro = ListaEspera(
        empresa=body.empresa,
        nombre=body.nombre,
        correo=body.correo,
        telefono=body.telefono
    )

    db.add(registro)
    await db.commit()

    try:
        enviar_correo_lista_espera(
            destinatario=body.correo,
            nombre=body.nombre,
            empresa=body.empresa
        )
    except Exception as e:
        print(f"Error enviando correo: {e}")

    return {
        "ok": True
    }
    
def enviar_correo_lista_espera(
    destinatario: str,
    nombre: str,
    empresa: str
):

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
    <meta charset="utf-8">
    </head>

    <body style="margin:0;padding:0;background:#f4f6f9;font-family:Arial,Helvetica,sans-serif;">

    <table width="100%" cellpadding="0" cellspacing="0">
    <tr>
    <td align="center" style="padding:40px 20px;">

    <table width="650" cellpadding="0" cellspacing="0"
    style="background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 5px 20px rgba(0,0,0,.08);">

        <tr>
            <td style="background:#0d6efd;padding:40px;text-align:center;">

                <img
                    src="https://i.postimg.cc/Mp0ZXHtg/logowhite.png"
                    width="180"
                    alt="FactuPlus"
                    style="display:block;margin:auto;margin-bottom:25px;"
                >

                <h2 style="color:white;margin:0;">
                    ¡Gracias por registrarte!
                </h2>

                <p style="color:white;opacity:.9;margin-top:12px;">
                    Ya formas parte de nuestra lista de espera.
                </p>

            </td>
        </tr>

        <tr>
            <td style="padding:40px;">

                <h2 style="margin-top:0;color:#212529;">
                    Hola {nombre},
                </h2>

                <p style="font-size:16px;line-height:1.8;color:#495057;">

                    Hemos recibido correctamente tu solicitud para unirte
                    a la lista de espera de <strong>FactuPlus</strong>.

                </p>

                <div style="
                    background:#f8f9fa;
                    border-left:5px solid #0d6efd;
                    padding:20px;
                    border-radius:8px;
                    margin:30px 0;
                ">

                    <p style="margin:0;">
                        <strong>Empresa:</strong> {empresa}
                    </p>

                    <p style="margin-top:10px;margin-bottom:0;">
                        <strong>Correo:</strong> {destinatario}
                    </p>

                </div>

                <p style="
                    color:#495057;
                    line-height:1.8;
                    font-size:15px;
                ">
                    Nuestro equipo revisará tu solicitud y te notificará
                    por este mismo correo cuando tu acceso esté disponible.
                </p>

                <div style="
                    background:#eaf4ff;
                    border-radius:8px;
                    padding:18px;
                    margin-top:30px;
                ">

                    <strong>¿Qué sigue?</strong>

                    <ul style="margin-top:12px;line-height:1.8;">
                        <li>Revisaremos tu solicitud.</li>
                        <li>Prepararemos tu acceso.</li>
                        <li>Recibirás un correo cuando puedas comenzar a utilizar FactuPlus.</li>
                    </ul>

                </div>

            </td>
        </tr>

        <tr>
            <td style="
                background:#f8f9fa;
                padding:25px;
                text-align:center;
                color:#6c757d;
                font-size:12px;
            ">

                © FactuPlus • Sistema de Facturación y Gestión Empresarial

            </td>
        </tr>

    </table>

    </td>
    </tr>
    </table>

    </body>
    </html>
    """

    msg = EmailMessage()

    msg["Subject"] = "🎉 Ya estás en la lista de espera de FactuPlus"

    msg["From"] = EMAIL_FROM

    msg["To"] = destinatario

    msg.set_content(
        f"""
Hola {nombre},

Gracias por registrarte en la lista de espera de FactuPlus.

Hemos recibido correctamente tu solicitud para la empresa:

{empresa}

Te notificaremos por este mismo correo cuando tu acceso esté disponible.

Equipo FactuPlus
https://factuplus.com.do
"""
    )

    msg.add_alternative(
        html,
        subtype="html"
    )

    with smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT
    ) as smtp:

        smtp.login(
            SMTP_USER,
            SMTP_APP_PASSWORD
        )

        smtp.send_message(msg)

    return True

""" Resturar con token temporal """

async def verificar_token_restore(
    token_tmp: str,
    empresa_uuid: str
):

    try:

        payload = jwt.decode(
            token_tmp,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

    except JWTError:

        raise HTTPException(
            status_code=401,
            detail="Token temporal inválido"
        )

    if payload.get("tipo") != "restore":
        raise HTTPException(
            status_code=401,
            detail="Token temporal inválido"
        )

    if str(payload.get("empresa_uuid")) != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    return payload

@app.get("/restore/empresa/changes")
async def restore_company_changes(
    empresa_uuid: str,
    since: str | None = None,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()
    
    print("TOKEN TEMPORAL:", token_tmp)
    print("EMPRESA UUID:", empresa_uuid)
    print("SINCE:", since)

    try:

        payload = jwt.decode(
            token_tmp,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

    except JWTError:

        raise HTTPException(
            status_code=401,
            detail="Token temporal inválido"
        )

    if str(payload.get("empresa_uuid")) != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    query = select(Company).where(
        Company.uuid == empresa_uuid
    )

    if since:

        since_dt = parser.isoparse(since)

        if since_dt.tzinfo:
            since_dt = since_dt.replace(
                tzinfo=None
            )

        query = query.where(
            Company.updated_at > since_dt
        )

    result = await db.execute(query)

    company = result.scalar_one_or_none()

    if not company:
        return []

    return [
        {
            "uuid": company.uuid,
            "nombre": company.nombre,
            "telefono": company.telefono,
            "rnc": company.rnc,
            "direccion": company.direccion,
            "ncf": company.ncf,
            "uso_balanza": company.uso_balanza,
            "facturas_electronicas": company.facturas_electronicas,
            "version": company.version,
            "sync_status": company.sync_status,
            "updated_at": (
                company.updated_at.isoformat()
                if company.updated_at
                else None
            )
        }
    ]
    
@app.get("/restore/usuarios/changes")
async def restore_users_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(User)
        .where(
            User.empresa_uuid == empresa_uuid
        )
        .order_by(
            User.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    users = result.scalars().all()

    return {
        "items": [
            {
                "id": str(u.id),

                "empresa_uuid":
                    u.empresa_uuid,

                "nombre":
                    u.nombre,

                "usuario":
                    u.usuario,

                "activo":
                    u.activo,

                "permitir_nube":
                    u.permitir_nube,

                "token":
                    u.token,

                "codigo":
                    u.codigo,

                "sync_status":
                    u.sync_status,

                "version":
                    u.version,

                "sync_cursor":
                    u.sync_cursor,

                "deleted_at":
                    u.deleted_at.isoformat()
                    if u.deleted_at
                    else None,

                "updated_at":
                    u.updated_at.isoformat()
                    if u.updated_at
                    else None,

                "created_at":
                    u.created_at.isoformat()
                    if u.created_at
                    else None
            }
            for u in users
        ],

        "has_more":
            len(users) == limit
    }
      
@app.get("/restore/cajas_config/changes")
async def restore_cajas_config_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(CajaConfig)
        .where(
            CajaConfig.empresa_uuid == empresa_uuid
        )
        .order_by(
            CajaConfig.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    cajas = result.scalars().all()

    return {
        "items": [
            {
                "id":
                    str(c.id),

                "empresa_uuid":
                    c.empresa_uuid,

                "nombre":
                    c.nombre,

                "activa":
                    c.activa,

                "sync_status":
                    c.sync_status,

                "sync_cursor":
                    c.sync_cursor,

                "deleted_at":
                    c.deleted_at.isoformat()
                    if c.deleted_at
                    else None,

                "updated_at":
                    c.updated_at.isoformat()
                    if c.updated_at
                    else None,

                "version":
                    c.version,

                "created_at":
                    c.created_at.isoformat()
                    if c.created_at
                    else None
            }
            for c in cajas
        ],

        "has_more":
            len(cajas) == limit
    }
    
 
@app.get("/restore/roles/changes")
async def restore_roles_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Rol)
        .where(
            Rol.empresa_uuid == empresa_uuid
        )
        .order_by(
            Rol.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(
        query
    )

    roles = result.scalars().all()

    return {
        "items": [
            {
                "id":
                    str(r.id),

                "empresa_uuid":
                    r.empresa_uuid,

                "nombre":
                    r.nombre,

                "descripcion":
                    r.descripcion,

                "sync_status":
                    r.sync_status,

                "version":
                    r.version,

                "nivel":
                    r.nivel,

                "sync_cursor":
                    r.sync_cursor,

                "updated_at":
                    r.updated_at.isoformat()
                    if r.updated_at
                    else None,

                "created_at":
                    r.created_at.isoformat()
                    if r.created_at
                    else None,

                "deleted_at":
                    r.deleted_at.isoformat()
                    if r.deleted_at
                    else None
            }
            for r in roles
        ],

        "has_more":
            len(roles) == limit
    }
    
@app.get("/restore/cajas/changes")
async def restore_cajas_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 1000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = select(Caja).where(
        Caja.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Caja.sync_cursor > cursor
        )

    query = query.order_by(
        Caja.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(
        query
    )

    cajas = result.scalars().all()

    print(
        "RESTORE CAJAS:",
        {
            "empresa_uuid": empresa_uuid,
            "cursor_recibido": cursor,
            "cantidad": len(cajas),
            "primer_cursor": (
                cajas[0].sync_cursor
                if cajas
                else None
            ),
            "ultimo_cursor": (
                cajas[-1].sync_cursor
                if cajas
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(c.id),

                "empresa_uuid":
                    c.empresa_uuid,

                "caja_config_id":
                    (
                        str(c.caja_config_id)
                        if c.caja_config_id
                        else None
                    ),

                "numero_sesion":
                    int(c.numero_sesion)
                    if c.numero_sesion is not None
                    else None,

                "usuario_id":
                    (
                        str(c.usuario_id)
                        if c.usuario_id
                        else None
                    ),

                "monto_inicial":
                    float(c.monto_inicial or 0),

                "monto_contado":
                    float(c.monto_contado)
                    if c.monto_contado is not None
                    else None,

                "diferencia":
                    float(c.diferencia)
                    if c.diferencia is not None
                    else None,

                "observacion":
                    c.observacion,

                "motivo_cierre":
                    c.motivo_cierre,

                "tipo_cierre":
                    c.tipo_cierre,

                "cerrada_por":
                    (
                        str(c.cerrada_por)
                        if c.cerrada_por
                        else None
                    ),

                "estado":
                    c.estado,

                "sync_status":
                    c.sync_status,

                "version":
                    c.version,

                "sync_cursor":
                    (
                        int(c.sync_cursor)
                        if c.sync_cursor is not None
                        else None
                    ),

                "fecha_apertura":
                    (
                        c.fecha_apertura.isoformat()
                        if c.fecha_apertura
                        else None
                    ),

                "fecha_cierre":
                    (
                        c.fecha_cierre.isoformat()
                        if c.fecha_cierre
                        else None
                    ),

                "updated_at":
                    (
                        c.updated_at.isoformat()
                        if c.updated_at
                        else None
                    ),

                "created_at":
                    (
                        c.created_at.isoformat()
                        if c.created_at
                        else None
                    ),

                "deleted_at":
                    (
                        c.deleted_at.isoformat()
                        if getattr(c, "deleted_at", None)
                        else None
                    )
            }
            for c in cajas
        ],

        "has_more":
            len(cajas) == limit
    }
    
@app.get("/restore/rol-permisos/changes")
async def restore_rol_permisos_changes(
    empresa_uuid: str,
    limit: int = 5000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(RolPermiso)
        .where(
            RolPermiso.empresa_uuid == empresa_uuid
        )
        .order_by(
            RolPermiso.sync_cursor.asc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    rol_permisos = result.scalars().all()

    print(
        "RESTORE ROL_PERMISOS:",
        {
            "empresa_uuid": empresa_uuid,
            "offset": offset,
            "cantidad": len(rol_permisos),
            "primer_cursor": (
                rol_permisos[0].sync_cursor
                if rol_permisos
                else None
            ),
            "ultimo_cursor": (
                rol_permisos[-1].sync_cursor
                if rol_permisos
                else None
            )
        }
    )

    return {
        "items": [
            {
                "empresa_uuid":
                    rp.empresa_uuid,

                "rol_id":
                    str(rp.rol_id),

                "permiso_id":
                    str(rp.permiso_id),

                "sync_status":
                    rp.sync_status,

                "version":
                    rp.version,

                "sync_cursor":
                    rp.sync_cursor,

                "updated_at":
                    rp.updated_at.isoformat()
                    if rp.updated_at
                    else None,

                "created_at":
                    rp.created_at.isoformat()
                    if rp.created_at
                    else None,

                "deleted_at":
                    rp.deleted_at.isoformat()
                    if rp.deleted_at
                    else None
            }
            for rp in rol_permisos
        ],

        "has_more":
            len(rol_permisos) == limit
    }
  
@app.get("/restore/usuario-roles/changes")
async def restore_usuario_roles_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(UsuarioRol)
        .where(
            UsuarioRol.empresa_uuid == empresa_uuid
        )
        .order_by(
            UsuarioRol.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(
        query
    )

    usuario_roles = result.scalars().all()

    return {
        "items": [
            {
                "usuario_id":
                    str(ur.usuario_id),

                "rol_id":
                    str(ur.rol_id),

                "empresa_uuid":
                    str(ur.empresa_uuid),

                "sync_status":
                    ur.sync_status,

                "version":
                    ur.version,

                "sync_cursor":
                    ur.sync_cursor,

                "updated_at":
                    ur.updated_at.isoformat()
                    if ur.updated_at
                    else None,

                "created_at":
                    ur.created_at.isoformat()
                    if ur.created_at
                    else None,

                "deleted_at":
                    ur.deleted_at.isoformat()
                    if ur.deleted_at
                    else None
            }
            for ur in usuario_roles
        ],

        "has_more":
            len(usuario_roles) == limit
    }
    
   
@app.get("/restore/caja_movimientos/changes")
async def restore_caja_movimientos_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(CajaMovimiento)
        .where(
            CajaMovimiento.empresa_uuid == empresa_uuid
        )
        .order_by(
            CajaMovimiento.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    movimientos = result.scalars().all()

    return {
        "items": [
            {
                "id": str(m.id),

                "empresa_uuid":
                    m.empresa_uuid,

                "caja_id":
                    str(m.caja_id)
                    if m.caja_id
                    else None,

                "usuario_id":
                    str(m.usuario_id)
                    if m.usuario_id
                    else None,

                "venta_id":
                    str(m.venta_id)
                    if m.venta_id
                    else None,

                "tipo":
                    m.tipo,

                "monto":
                    float(m.monto or 0),

                "descripcion":
                    m.descripcion,

                "solicitado_por":
                    str(m.solicitado_por)
                    if m.solicitado_por
                    else None,

                "autorizado_por":
                    str(m.autorizado_por)
                    if m.autorizado_por
                    else None,

                "requiere_autorizacion":
                    m.requiere_autorizacion,

                "estado_autorizacion":
                    m.estado_autorizacion,

                "fecha_autorizacion":
                    m.fecha_autorizacion.isoformat()
                    if m.fecha_autorizacion
                    else None,

                "sync_status":
                    m.sync_status,

                "sync_cursor":
                    m.sync_cursor,

                "updated_at":
                    m.updated_at.isoformat()
                    if m.updated_at
                    else None,

                "created_at":
                    m.created_at.isoformat()
                    if m.created_at
                    else None
            }
            for m in movimientos
        ],

        "has_more":
            len(movimientos) == limit
    }
      
@app.get("/restore/productos/changes")
async def restore_productos_changes(
    empresa_uuid: str,
    cursor: int | None = None,
    limit: int = 1000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = select(Producto).where(
        Producto.empresa_uuid == empresa_uuid
    )

    if cursor is not None:
        query = query.where(
            Producto.sync_cursor > cursor
        )

    query = query.order_by(
        Producto.sync_cursor.asc()
    )

    query = query.limit(
        limit
    )

    result = await db.execute(query)

    productos = result.scalars().all()

    return {
        "items": [
            {
                "id": str(p.id),
                "empresa_uuid": p.empresa_uuid,
                "codigo_barras": p.codigo_barras,
                "codigo_balanza": p.codigo_balanza,
                "codigo_interno": p.codigo_interno,
                "es_balanza": p.es_balanza,
                "nombre": p.nombre,
                "precio": float(p.precio or 0),
                "margen": float(p.margen or 0),
                "costo": float(p.costo or 0),
                "stock": float(p.stock or 0),
                "stock_minimo": float(p.stock_minimo or 0),
                "itbis": float(p.itbis or 0),
                "unidad_id": str(p.unidad_id)
                    if p.unidad_id
                    else None,
                "activo": p.activo,
                "sync_status": p.sync_status,
                "version": p.version,
                "sync_cursor": (
                    int(p.sync_cursor)
                    if p.sync_cursor is not None
                    else None
                ),
                "updated_at": (
                    p.updated_at.isoformat()
                    if p.updated_at
                    else None
                ),
                "created_at": (
                    p.created_at.isoformat()
                    if p.created_at
                    else None
                ),
                "deleted_at": (
                    p.deleted_at.isoformat()
                    if p.deleted_at
                    else None
                )
            }
            for p in productos
        ],
        "has_more": len(productos) == limit
    }
    
@app.get("/restore/historial-stock/changes")
async def restore_historial_stock_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(HistorialStock)
        .where(
            HistorialStock.empresa_uuid == empresa_uuid
        )
        .order_by(
            HistorialStock.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    movimientos = result.scalars().all()

    return {
        "items": [
            {
                "movimiento_id":
                    str(m.movimiento_id),

                "operacion_id":
                    str(m.operacion_id),

                "empresa_uuid":
                    m.empresa_uuid,

                "producto_id":
                    str(m.producto_id),

                "tipo_movimiento":
                    m.tipo_movimiento,

                "cantidad":
                    float(m.cantidad or 0),

                "stock_antes":
                    float(m.stock_antes or 0),

                "stock_despues":
                    float(m.stock_despues or 0),

                "referencia":
                    m.referencia,

                "usuario_id":
                    str(m.usuario_id)
                    if m.usuario_id
                    else None,

                "procesado_en":
                    m.procesado_en.isoformat()
                    if m.procesado_en
                    else None,

                "created_at":
                    m.created_at.isoformat()
                    if m.created_at
                    else None,

                "sync_cursor":
                    m.sync_cursor
            }
            for m in movimientos
        ],

        "has_more":
            len(movimientos) == limit
    }

@app.get("/restore/pagos/changes")
async def restore_pagos_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Pago)
        .where(
            Pago.empresa_uuid == empresa_uuid
        )
        .order_by(
            Pago.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    pagos = result.scalars().all()

    return {
        "items": [
            {
                "id": str(p.id),

                "empresa_uuid":
                    p.empresa_uuid,

                "cliente_id":
                    str(p.cliente_id)
                    if p.cliente_id
                    else None,
                    
                "abono_global_id":
                    str(p.abono_global_id)
                    if p.abono_global_id
                    else None,

                "venta_id":
                    str(p.venta_id),

                "metodo_pago_id":
                    str(p.metodo_pago_id),

                "monto":
                    float(p.monto or 0),

                "referencia":
                    p.referencia,

                "autorizacion":
                    p.autorizacion,

                "ultimos_4":
                    p.ultimos_4,

                "banco":
                    p.banco,

                "observacion":
                    p.observacion,

                "estado":
                    p.estado,

                "fecha":
                    p.fecha.isoformat()
                    if p.fecha
                    else None,

                "sync_status":
                    p.sync_status,

                "version":
                    p.version,

                "sync_cursor":
                    p.sync_cursor,

                "updated_at":
                    p.updated_at.isoformat()
                    if p.updated_at
                    else None,

                "created_at":
                    p.created_at.isoformat()
                    if p.created_at
                    else None,

                "deleted_at":
                    p.deleted_at.isoformat()
                    if p.deleted_at
                    else None
            }
            for p in pagos
        ],

        "has_more":
            len(pagos) == limit
    }

@app.get("/restore/venta-detalles/changes")
async def restore_venta_detalles_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(VentaDetalle)
        .where(
            VentaDetalle.empresa_uuid == empresa_uuid
        )
        .order_by(
            VentaDetalle.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)
    detalles = result.scalars().all()

    return {
        "items": [
            {
                "id": str(d.id),

                "empresa_uuid": d.empresa_uuid,

                "venta_id": (
                    str(d.venta_id)
                    if d.venta_id
                    else None
                ),

                "producto_id": str(d.producto_id),

                "cantidad": float(d.cantidad or 0),

                "precio_unitario": float(
                    d.precio_unitario or 0
                ),

                "subtotal": float(d.subtotal or 0),

                "descuento_tipo": d.descuento_tipo,

                "descuento_porcentaje": float(
                    d.descuento_porcentaje or 0
                ),

                "descuento_monto": float(
                    d.descuento_monto or 0
                ),

                "descuentos_promocionales": (
                    d.descuentos_promocionales or []
                ),

                                "tasa_itbis": float(
                    d.tasa_itbis or 0
                ),

                "itbis": float(
                    d.itbis or 0
                ),

            

                "itbis_neto": float(
                    d.itbis_neto or 0
                ),

                "reduccion_itbis": float(
                    d.reduccion_itbis or 0
                ),

                "base_imponible": float(
                    d.base_imponible or 0
                ),

                "descuento_global_asignado": float(
                    d.descuento_global_asignado or 0
                ),

                "total": float(
                    d.total or 0
                ),

                "sync_status": d.sync_status,

                "version": d.version,

                "sync_cursor": d.sync_cursor,

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                ),

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "deleted_at": (
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None
                )
            }
            for d in detalles
        ],

        "has_more": len(detalles) == limit
    }
      
@app.get("/restore/ventas/changes")
async def restore_ventas_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Venta)
        .where(
            Venta.empresa_uuid == empresa_uuid
        )
        .order_by(
            Venta.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    ventas = result.scalars().all()

    return {
        "items": [
            {
                "id": str(v.id),

                "empresa_uuid":
                    v.empresa_uuid,

                "cliente_id":
                    str(v.cliente_id)
                    if v.cliente_id
                    else None,
                    
                "atendido_por":
                    str(v.atendido_por)
                    if v.atendido_por
                    else None,

                "caja_id":
                    str(v.caja_id)
                    if v.caja_id
                    else None,

                "total":
                    float(v.total or 0),

                "monto_pagado":
                    float(v.monto_pagado or 0),

                "monto_pendiente":
                    float(v.monto_pendiente or 0),

                "subtotal":
                    float(v.subtotal or 0),
                    
                "itbis":
                    float(v.itbis or 0),
                    
                "descuento_tipo":
                    v.descuento_tipo,
                    
                "descuento_porcentaje":
                    float(v.descuento_porcentaje or 0),
                    
                "descuento_monto":
                    float(v.descuento_monto or 0),
                    
                 "cambio":
                    float(v.cambio or 0),

                "sync_status":
                    v.sync_status,

                "version":
                    v.version,

                "sync_cursor":
                    v.sync_cursor,

                "observacion":
                    v.observacion,

                "motivo_anulacion":
                    v.motivo_anulacion,

                "tipo_pago":
                    v.tipo_pago,

                "fecha":
                    v.fecha.isoformat()
                    if v.fecha
                    else None,

                "fecha_vencimiento":
                    v.fecha_vencimiento.isoformat()
                    if v.fecha_vencimiento
                    else None,

                "estado":
                    v.estado,

                "deleted_at":
                    v.deleted_at.isoformat()
                    if v.deleted_at
                    else None,

                "updated_at":
                    v.updated_at.isoformat()
                    if v.updated_at
                    else None,

                "created_at":
                    v.created_at.isoformat()
                    if v.created_at
                    else None
            }
            for v in ventas
        ],
        "has_more":
            len(ventas) == limit
    }
    
@app.get("/restore/compras/changes")
async def restore_compras_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Compra)
        .where(
            Compra.empresa_uuid == empresa_uuid
        )
        .order_by(
            Compra.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(
        query
    )

    compras = result.scalars().all()

    resultado = []

    for compra in compras:

        detalle_query = select(
            CompraDetalle
        ).where(
            CompraDetalle.compra_id == compra.id,
            CompraDetalle.empresa_uuid == empresa_uuid
        )

        detalle_q = await db.execute(
            detalle_query
        )

        detalles = detalle_q.scalars().all()

        resultado.append({
            "id":
                str(compra.id),

            "empresa_uuid":
                compra.empresa_uuid,

            "numero_compra":
                compra.numero_compra,

            "suplidor_id":
                str(compra.suplidor_id)
                if compra.suplidor_id
                else None,

            "usuario_id":
                str(compra.usuario_id)
                if compra.usuario_id
                else None,

            "numero_factura":
                compra.numero_factura,

            "subtotal":
                compra.subtotal,

            "descuento":
                compra.descuento,

            "itbis":
                compra.itbis,

            "total":
                compra.total,

            "created_at":
                compra.created_at.isoformat()
                if compra.created_at
                else None,

            "updated_at":
                compra.updated_at.isoformat()
                if compra.updated_at
                else None,

            "deleted_at":
                compra.deleted_at.isoformat()
                if compra.deleted_at
                else None,

            "sync_status":
                compra.sync_status,

            "version":
                compra.version,

            "sync_cursor":
                compra.sync_cursor,

            "detalles": [
                {
                    "id":
                        str(detalle.id),

                    "empresa_uuid":
                        detalle.empresa_uuid,

                    "compra_id":
                        str(detalle.compra_id),

                    "producto_id":
                        str(detalle.producto_id)
                        if detalle.producto_id
                        else None,

                    "cantidad":
                        detalle.cantidad,

                    "costo_unitario":
                        detalle.costo_unitario,

                    "subtotal":
                        detalle.subtotal,

                    "created_at":
                        detalle.created_at.isoformat()
                        if detalle.created_at
                        else None,

                    "updated_at":
                        detalle.updated_at.isoformat()
                        if detalle.updated_at
                        else None,

                    "sync_status":
                        detalle.sync_status,

                    "version":
                        detalle.version,

                    "sync_cursor":
                        detalle.sync_cursor
                }
                for detalle in detalles
            ]
        })

    return {
        "items": resultado,
        "has_more":
            len(compras) == limit
    }

@app.get("/restore/clientes/changes")
async def restore_clientes_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Cliente)
        .where(
            Cliente.empresa_uuid == empresa_uuid
        )
        .order_by(
            Cliente.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    clientes = result.scalars().all()

    return {
        "items": [
            {
                "id":
                    str(cliente.id),

                "codigo":
                    cliente.codigo,

                "nombre":
                    cliente.nombre,

                "telefono":
                    cliente.telefono,

                "email":
                    cliente.email,

                "direccion":
                    cliente.direccion,

                "ciudad":
                    cliente.ciudad,

                "sector":
                    cliente.sector,

                "documento":
                    cliente.documento,

                "limite_credito":
                    float(cliente.limite_credito or 0),

                "balance":
                    float(cliente.balance or 0),

                "estado_credito":
                    cliente.estado_credito,

                "activo":
                    cliente.activo,

                "empresa_uuid":
                    cliente.empresa_uuid,

                "sync_status":
                    cliente.sync_status,

                "version":
                    cliente.version,

                "sync_cursor":
                    cliente.sync_cursor,

                "deleted_at":
                    cliente.deleted_at.isoformat()
                    if cliente.deleted_at
                    else None,

                "updated_at":
                    cliente.updated_at.isoformat()
                    if cliente.updated_at
                    else None,

                "created_at":
                    cliente.created_at.isoformat()
                    if cliente.created_at
                    else None
            }
            for cliente in clientes
        ],

        "has_more":
            len(clientes) == limit
    }
    


@app.get("/restore/abonos-clientes/changes")
async def restore_abonos_clientes_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(AbonoCliente)
        .where(
            AbonoCliente.empresa_uuid == empresa_uuid
        )
        .order_by(
            AbonoCliente.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    abonos = result.scalars().all()

    return {
        "items": [
            {
                "id": str(abono.id),

                "empresa_uuid": abono.empresa_uuid,

                "cliente_id": str(abono.cliente_id)
                if abono.cliente_id else None,

                "venta_id": str(abono.venta_id)
                if abono.venta_id else None,

                "monto_total": float(abono.monto_total or 0),

                "usuario_id": str(abono.usuario_id)
                if abono.usuario_id else None,

                "caja_id": str(abono.caja_id)
                if abono.caja_id else None,

                "observacion": abono.observacion,

                "estado": abono.estado,

                "sync_status": abono.sync_status,

                "sync_cursor": abono.sync_cursor,

                "version": abono.version,

                "fecha": abono.fecha.isoformat()
                if abono.fecha else None,

                "created_at": abono.created_at.isoformat()
                if abono.created_at else None,

                "updated_at": abono.updated_at.isoformat()
                if abono.updated_at else None
            }
            for abono in abonos
        ],

        "has_more": len(abonos) == limit
    }


@app.get("/restore/compras-detalles/changes")
async def restore_compras_detalles_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(CompraDetalle)
        .where(
            CompraDetalle.empresa_uuid == empresa_uuid
        )
        .order_by(
            CompraDetalle.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    detalles = result.scalars().all()

    print(
        "RESTORE COMPRAS DETALLES:",
        {
            "empresa_uuid": empresa_uuid,
            "offset": offset,
            "limit": limit,
            "cantidad": len(detalles),
            "primer_cursor": (
                detalles[0].sync_cursor
                if detalles
                else None
            ),
            "ultimo_cursor": (
                detalles[-1].sync_cursor
                if detalles
                else None
            )
        }
    )

    return {
        "items": [
            {
                "id": str(detalle.id),
                "empresa_uuid": detalle.empresa_uuid,
                "compra_id": str(detalle.compra_id),
                "producto_id": (
                    str(detalle.producto_id)
                    if detalle.producto_id
                    else None
                ),
                "cantidad": detalle.cantidad,
                "costo_unitario": detalle.costo_unitario,
                "subtotal": detalle.subtotal,
                "created_at": (
                    detalle.created_at.isoformat()
                    if detalle.created_at
                    else None
                ),
                "updated_at": (
                    detalle.updated_at.isoformat()
                    if detalle.updated_at
                    else None
                ),
                "sync_status": detalle.sync_status,
                "version": detalle.version,
                "sync_cursor": detalle.sync_cursor
            }
            for detalle in detalles
        ],
        "has_more": len(detalles) == limit
    }

@app.get("/restore/unidades_medida/changes")
async def restore_unidades_medida_changes(
    empresa_uuid: str,
    limit: int = 5000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(UnidadMedida)
        .where(
            UnidadMedida.empresa_uuid == empresa_uuid
        )
        .order_by(
            UnidadMedida.updated_at.asc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    unidades = result.scalars().all()

    return {
        "items": [
            {
                "id": str(u.id),

                "empresa_uuid":
                    u.empresa_uuid,

                "nombre":
                    u.nombre,

                "plural":
                    u.plural,

                "permitir_decimal":
                    u.permitir_decimal,

                "sync_status":
                    u.sync_status,

                "version":
                    u.version,

                "updated_at":
                    u.updated_at.isoformat()
                    if u.updated_at
                    else None,

                "created_at":
                    u.created_at.isoformat()
                    if u.created_at
                    else None,

                "deleted_at":
                    u.deleted_at.isoformat()
                    if u.deleted_at
                    else None
            }
            for u in unidades
        ],
        "has_more": len(unidades) == limit
    }

@app.get("/restore/metodos-pago/changes")
async def restore_metodos_pago_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(MetodoPago)
        .where(
            MetodoPago.empresa_uuid == empresa_uuid
        )
        .order_by(
            MetodoPago.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    metodos_pago = result.scalars().all()

    return {
        "items": [
            {
                "id":
                    str(mp.id),

                "empresa_uuid":
                    mp.empresa_uuid,

                "nombre":
                    mp.nombre,

                "activo":
                    mp.activo,

                "created_at":
                    mp.created_at.isoformat()
                    if mp.created_at
                    else None,

                "updated_at":
                    mp.updated_at.isoformat()
                    if mp.updated_at
                    else None,

                "sync_status":
                    mp.sync_status,

                "version":
                    mp.version,

                "sync_cursor":
                    mp.sync_cursor
            }
            for mp in metodos_pago
        ],
        "has_more":
            len(metodos_pago) == limit
    }
    
@app.get("/restore/suplidores/changes")
async def restore_suplidores_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Suplidor)
        .where(
            Suplidor.empresa_uuid == empresa_uuid
        )
        .order_by(
            Suplidor.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(
        query
    )

    suplidores = result.scalars().all()

    return {
        "items": [
            {
                "id": str(s.id),

                "empresa_uuid":
                    s.empresa_uuid,

                "numero_suplidor":
                    s.numero_suplidor,

                "nombre":
                    s.nombre,

                "rnc":
                    s.rnc,

                "contacto":
                    s.contacto,

                "correo":
                    s.correo,

                "telefono":
                    s.telefono,

                "direccion":
                    s.direccion,

                "activo":
                    s.activo,

                "created_at":
                    s.created_at.isoformat()
                    if s.created_at
                    else None,

                "updated_at":
                    s.updated_at.isoformat()
                    if s.updated_at
                    else None,

                "deleted_at":
                    s.deleted_at.isoformat()
                    if s.deleted_at
                    else None,

                "sync_status":
                    s.sync_status,

                "version":
                    s.version,

                "sync_cursor":
                    s.sync_cursor
            }
            for s in suplidores
        ],

        "has_more":
            len(suplidores) == limit
    }
    
@app.get("/restore/devoluciones/changes")
async def restore_devoluciones_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Devolucion)
        .where(
            Devolucion.empresa_uuid == empresa_uuid
        )
        .order_by(
            Devolucion.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    devoluciones = result.scalars().all()

    return {
        "items": [
            {
                "id":
                    str(d.id),

                "empresa_uuid":
                    d.empresa_uuid,

                "venta_id":
                    str(d.venta_id)
                    if d.venta_id
                    else None,

                "cliente_id":
                    str(d.cliente_id)
                    if d.cliente_id
                    else None,

                "caja":
                    d.caja,

                "ncf":
                    d.ncf,

                "ncf_modificado":
                    d.ncf_modificado,

                "fecha":
                    d.fecha.isoformat()
                    if d.fecha
                    else None,

                "tipo":
                    d.tipo,

                "subtotal":
                    float(d.subtotal or 0),

                "itbis":
                    float(d.itbis or 0),

                "total":
                    float(d.total or 0),

                "motivo":
                    d.motivo,

                "estado":
                    d.estado,

                "usuario_id":
                    str(d.usuario_id)
                    if d.usuario_id
                    else None,

                "sync_status":
                    d.sync_status,

                "sync_cursor":
                    d.sync_cursor,

                "deleted_at":
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None,

                "created_at":
                    d.created_at.isoformat()
                    if d.created_at
                    else None,

                "updated_at":
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
            }
            for d in devoluciones
        ],

        "has_more":
            len(devoluciones) == limit
    }

@app.get("/restore/devolucion-detalles/changes")
async def restore_devolucion_detalles_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(DevolucionDetalle)
        .where(
            DevolucionDetalle.empresa_uuid == empresa_uuid
        )
        .order_by(
            DevolucionDetalle.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    detalles = result.scalars().all()

    return {
        "items": [
            {
                "id":
                    str(d.id),

                "empresa_uuid":
                    str(d.empresa_uuid),

                "devolucion_id":
                    str(d.devolucion_id),

                "venta_detalle_id":
                    str(d.venta_detalle_id),

                "producto_id":
                    str(d.producto_id),

                "cantidad":
                    float(d.cantidad or 0),

                "precio_unitario":
                    float(d.precio_unitario or 0),

                "subtotal":
                    float(d.subtotal or 0),

                "itbis":
                    float(d.itbis or 0),

                "total":
                    float(d.total or 0),

                "sync_status":
                    d.sync_status,

                "sync_cursor":
                    d.sync_cursor,

                "deleted_at":
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None,

                "created_at":
                    d.created_at.isoformat()
                    if d.created_at
                    else None,

                "updated_at":
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
            }
            for d in detalles
        ],

        "has_more":
            len(detalles) == limit
    }
    

@app.get("/restore/cotizaciones/changes")
async def restore_cotizaciones_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Cotizacion)
        .where(
            Cotizacion.empresa_uuid == empresa_uuid
        )
        .order_by(
            Cotizacion.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    cotizaciones = result.scalars().all()

    return {
        "items": [
            {
                "id": str(c.id),

                "empresa_uuid": c.empresa_uuid,

                "cliente_id": str(c.cliente_id)
                if c.cliente_id
                else None,

                "usuario_id": str(c.usuario_id)
                if c.usuario_id
                else None,

                "modificado_por": str(c.modificado_por)
                if c.modificado_por
                else None,

                "fecha": c.fecha.isoformat()
                if c.fecha
                else None,

                "fecha_vencimiento": c.fecha_vencimiento.isoformat()
                if c.fecha_vencimiento
                else None,

                "estado": c.estado,

                "subtotal": float(c.subtotal or 0),

                "descuento": float(c.descuento or 0),

                "impuesto": float(c.impuesto or 0),

                "total": float(c.total or 0),

                "observaciones": c.observaciones,

                "condiciones": c.condiciones,

                "venta_id": str(c.venta_id)
                if c.venta_id
                else None,

                "sync_status": c.sync_status,

                "version": c.version,

                "sync_cursor": c.sync_cursor,

                "deleted_at": c.deleted_at.isoformat()
                if c.deleted_at
                else None,

                "created_at": c.created_at.isoformat()
                if c.created_at
                else None,

                "updated_at": c.updated_at.isoformat()
                if c.updated_at
                else None
            }
            for c in cotizaciones
        ],

        "has_more": len(cotizaciones) == limit
    }
    
@app.get("/restore/cotizacion-detalles/changes")
async def restore_cotizacion_detalles_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(CotizacionDetalle)
        .where(
            CotizacionDetalle.empresa_uuid == empresa_uuid
        )
        .order_by(
            CotizacionDetalle.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    detalles = result.scalars().all()

    return {
        "items": [
            {
                "id": str(d.id),
                "empresa_uuid": str(d.empresa_uuid),
                "cotizacion_id": str(d.cotizacion_id),
                "producto_id": str(d.producto_id) if d.producto_id else None,
                "descripcion": d.descripcion,
                "cantidad": float(d.cantidad or 0),
                "precio": float(d.precio or 0),
                "descuento": float(d.descuento or 0),
                "impuesto": float(d.impuesto or 0),
                "total": float(d.total or 0),
                "sync_status": d.sync_status,
                "version": d.version,
                "sync_cursor": d.sync_cursor,
                "deleted_at": d.deleted_at.isoformat() if d.deleted_at else None,
                "created_at": d.created_at.isoformat() if d.created_at else None,
                "updated_at": d.updated_at.isoformat() if d.updated_at else None
            }
            for d in detalles
        ],
        "has_more": len(detalles) == limit
    }
  

@app.get("/restore/descuentos/changes")
async def restore_descuentos_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.split(
        " ",
        1
    )[1].strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(Descuento)
        .where(
            Descuento.empresa_uuid == empresa_uuid
        )
        .order_by(
            Descuento.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    descuentos = result.scalars().all()

    return {
        "items": [
            {
                "id": str(d.id),

                "empresa_uuid": d.empresa_uuid,

                "nombre": d.nombre,

                "tipo": d.tipo,

                "valor": float(d.valor or 0),

                "aplicar_a": d.aplicar_a,

                "usar_condiciones": d.usar_condiciones,

                "operador_condiciones": d.operador_condiciones,

                "fecha_inicio": (
                    d.fecha_inicio.isoformat()
                    if d.fecha_inicio
                    else None
                ),

                "fecha_fin": (
                    d.fecha_fin.isoformat()
                    if d.fecha_fin
                    else None
                ),

                "activo": d.activo,

                "usar_producto_beneficiario": (
                    d.usar_producto_beneficiario
                ),

                "aplicar_a_todas_unidades_beneficiario": (
                    d.aplicar_a_todas_unidades_beneficiario
                ),

                "beneficiario_tipo": d.beneficiario_tipo,

                "beneficiario_valor": (
                    float(d.beneficiario_valor)
                    if d.beneficiario_valor is not None
                    else None
                ),

                "se_repite": d.se_repite,

                "sync_status": d.sync_status,

                "sync_cursor": d.sync_cursor,

                "version": d.version,

                "deleted_at": (
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None
                ),

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in descuentos
        ],

        "has_more": len(descuentos) == limit
    }  
    
@app.get("/restore/descuento-productos/changes")
async def restore_descuento_productos_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.split(
        " ",
        1
    )[1].strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(DescuentoProducto)
        .where(
            DescuentoProducto.empresa_uuid == empresa_uuid
        )
        .order_by(
            DescuentoProducto.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    relaciones = result.scalars().all()

    return {
        "items": [
            {
                "id": str(r.id),

                "empresa_uuid": r.empresa_uuid,

                "descuento_id": str(r.descuento_id),

                "producto_id": str(r.producto_id),

                "sync_status": r.sync_status,

                "sync_cursor": r.sync_cursor,

                "version": r.version,

                "deleted_at": (
                    r.deleted_at.isoformat()
                    if r.deleted_at
                    else None
                ),

                "created_at": (
                    r.created_at.isoformat()
                    if r.created_at
                    else None
                ),

                "updated_at": (
                    r.updated_at.isoformat()
                    if r.updated_at
                    else None
                )
            }
            for r in relaciones
        ],

        "has_more": len(relaciones) == limit
    }

@app.get("/restore/descuento-dias/changes")
async def restore_descuento_dias_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.split(
        " ",
        1
    )[1].strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(DescuentoDia)
        .where(
            DescuentoDia.empresa_uuid == empresa_uuid
        )
        .order_by(
            DescuentoDia.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    dias = result.scalars().all()

    return {
        "items": [
            {
                "id": str(d.id),

                "empresa_uuid": d.empresa_uuid,

                "descuento_id": str(d.descuento_id),

                "dia": d.dia,

                "sync_status": d.sync_status,

                "sync_cursor": d.sync_cursor,

                "version": d.version,

                "deleted_at": (
                    d.deleted_at.isoformat()
                    if d.deleted_at
                    else None
                ),

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in dias
        ],

        "has_more": len(dias) == limit
    }

@app.get("/restore/descuento-condiciones/changes")
async def restore_descuento_condiciones_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.split(
        " ",
        1
    )[1].strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(DescuentoCondicion)
        .where(
            DescuentoCondicion.empresa_uuid == empresa_uuid
        )
        .order_by(
            DescuentoCondicion.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    condiciones = result.scalars().all()

    return {
        "items": [
            {
                "id": str(c.id),

                "empresa_uuid": c.empresa_uuid,

                "descuento_id": str(c.descuento_id),

                "tipo": c.tipo,

                "operador": c.operador,

                "valor_numero": (
                    float(c.valor_numero)
                    if c.valor_numero is not None
                    else None
                ),

                "valor_numero_2": (
                    float(c.valor_numero_2)
                    if c.valor_numero_2 is not None
                    else None
                ),

                "valor_texto": c.valor_texto,

                "valor_texto_2": c.valor_texto_2,

                "producto_id": (
                    str(c.producto_id)
                    if c.producto_id
                    else None
                ),

                "cliente_id": (
                    str(c.cliente_id)
                    if c.cliente_id
                    else None
                ),

                "metodo_pago_id": (
                    str(c.metodo_pago_id)
                    if c.metodo_pago_id
                    else None
                ),

                "sync_status": c.sync_status,

                "sync_cursor": c.sync_cursor,

                "version": c.version,

                "deleted_at": (
                    c.deleted_at.isoformat()
                    if c.deleted_at
                    else None
                ),

                "created_at": (
                    c.created_at.isoformat()
                    if c.created_at
                    else None
                ),

                "updated_at": (
                    c.updated_at.isoformat()
                    if c.updated_at
                    else None
                )
            }
            for c in condiciones
        ],

        "has_more": len(condiciones) == limit
    }

@app.get("/restore/descuento-clientes/changes")
async def restore_descuento_clientes_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.split(
        " ",
        1
    )[1].strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(DescuentoCliente)
        .where(
            DescuentoCliente.empresa_uuid == empresa_uuid
        )
        .order_by(
            DescuentoCliente.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    relaciones = result.scalars().all()

    return {
        "items": [
            {
                "id": str(r.id),

                "empresa_uuid": r.empresa_uuid,

                "descuento_id": str(r.descuento_id),

                "cliente_id": str(r.cliente_id),

                "sync_status": r.sync_status,

                "sync_cursor": r.sync_cursor,

                "version": r.version,

                "deleted_at": (
                    r.deleted_at.isoformat()
                    if r.deleted_at
                    else None
                ),

                "created_at": (
                    r.created_at.isoformat()
                    if r.created_at
                    else None
                ),

                "updated_at": (
                    r.updated_at.isoformat()
                    if r.updated_at
                    else None
                )
            }
            for r in relaciones
        ],

        "has_more": len(relaciones) == limit
    }


@app.get("/restore/auditorias-inventario/changes")
async def restore_auditorias_inventario_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(AuditoriaInventario)
        .where(
            AuditoriaInventario.empresa_uuid == empresa_uuid
        )
        .order_by(
            AuditoriaInventario.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    auditorias = result.scalars().all()

    return {
        "items": [
            {
                "id": str(a.id),

                "empresa_uuid": a.empresa_uuid,

                "nombre": a.nombre,
                "tipo": a.tipo,
                "estado": a.estado,

                "fecha_inicio": (
                    a.fecha_inicio.isoformat()
                    if a.fecha_inicio
                    else None
                ),

                "fecha_finalizacion": (
                    a.fecha_finalizacion.isoformat()
                    if a.fecha_finalizacion
                    else None
                ),

                "fecha_programada": (
                    a.fecha_programada.isoformat()
                    if a.fecha_programada
                    else None
                ),

                "usuario_creador": (
                    str(a.usuario_creador)
                    if a.usuario_creador
                    else None
                ),

                "observaciones": a.observaciones,

                "total_productos": a.total_productos,
                "productos_contados": a.productos_contados,
                "productos_con_diferencias": a.productos_con_diferencias,

                "sync_status": a.sync_status,
                "version": a.version,
                "sync_cursor": a.sync_cursor,

                "created_at": (
                    a.created_at.isoformat()
                    if a.created_at
                    else None
                ),

                "updated_at": (
                    a.updated_at.isoformat()
                    if a.updated_at
                    else None
                ),

                "deleted_at": (
                    a.deleted_at.isoformat()
                    if a.deleted_at
                    else None
                )
            }
            for a in auditorias
        ],

        "has_more": len(auditorias) == limit
    }
    
@app.get("/restore/auditorias-inventario-detalles/changes")
async def restore_auditorias_inventario_detalles_changes(
    empresa_uuid: str,
    limit: int = 1000,
    offset: int = 0,
    auditoria_id: UUID | None = None,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):

    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token requerido"
        )

    token_tmp = authorization.replace(
        "Bearer ",
        ""
    ).strip()

    await verificar_token_restore(
        token_tmp,
        empresa_uuid
    )

    query = (
        select(AuditoriaInventarioDetalle)
        .where(
            AuditoriaInventarioDetalle.empresa_uuid == empresa_uuid
        )
    )

    if auditoria_id is not None:
        query = query.where(
            AuditoriaInventarioDetalle.auditoria_id == auditoria_id
        )

    query = (
        query
        .order_by(
            AuditoriaInventarioDetalle.sync_cursor.desc()
        )
        .limit(limit)
        .offset(offset)
    )

    result = await db.execute(query)

    detalles = result.scalars().all()

    return {
        "items": [
            {
                "id": str(d.id),

                "empresa_uuid": d.empresa_uuid,

                "auditoria_id": str(d.auditoria_id),
                "producto_uuid": str(d.producto_uuid),

                "stock_teorico": float(d.stock_teorico or 0),

                "cantidad_contada": (
                    float(d.cantidad_contada)
                    if d.cantidad_contada is not None
                    else None
                ),

                "diferencia": float(d.diferencia or 0),
                "costo_unitario": float(d.costo_unitario or 0),
                "valor_diferencia": float(d.valor_diferencia or 0),

                "estado": d.estado,
                "requiere_reconteo": d.requiere_reconteo,
                "observacion": d.observacion,

                "sync_status": d.sync_status,
                "version": d.version,
                "sync_cursor": d.sync_cursor,

                "created_at": (
                    d.created_at.isoformat()
                    if d.created_at
                    else None
                ),

                "updated_at": (
                    d.updated_at.isoformat()
                    if d.updated_at
                    else None
                )
            }
            for d in detalles
        ],

        "has_more": len(detalles) == limit
    }  
    

from pydantic import BaseModel

class TokenTmpRequest(BaseModel):
    empresa_uuid: str


@app.post("/generate-token-tmp")
async def generate_token_tmp(body: TokenTmpRequest):

    token_tmp = jwt.encode(
        {
            "empresa_uuid": body.empresa_uuid,
            "tipo": "create",
            "exp": datetime.now(timezone.utc) + timedelta(minutes=30)
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )

    return {
        "ok": True,
        "token_tmp": token_tmp
    }
    
@app.get("/cotizacion/{empresa_uuid}/{cotizacion_id}")
async def abrir_cotizacion_publica(
    empresa_uuid: str,
    cotizacion_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
):
    query = select(Cotizacion).where(
        Cotizacion.id == cotizacion_id,
        Cotizacion.empresa_uuid == empresa_uuid,
        Cotizacion.deleted_at.is_(None),
        Cotizacion.estado.notin_(["borrador", "cancelada"]),
    )

    resultado = await db.execute(query)
    cotizacion = resultado.scalar_one_or_none()

    if not cotizacion:
        raise HTTPException(
            status_code=404,
            detail="Cotización no encontrada o no disponible",
        )

    query_detalles = select(CotizacionDetalle).where(
        CotizacionDetalle.cotizacion_id == cotizacion.id,
        CotizacionDetalle.deleted_at.is_(None),
    )

    resultado_detalles = await db.execute(query_detalles)
    detalles = resultado_detalles.scalars().all()

    return {
        "ok": True,
        "cotizacion": {
            "id": str(cotizacion.id),
            "empresa_uuid": cotizacion.empresa_uuid,
            "cliente_id": str(cotizacion.cliente_id) if cotizacion.cliente_id else None,
            "fecha": cotizacion.fecha.isoformat() if cotizacion.fecha else None,
            "fecha_vencimiento": (
                cotizacion.fecha_vencimiento.isoformat()
                if cotizacion.fecha_vencimiento else None
            ),
            "estado": cotizacion.estado,
            "subtotal": str(cotizacion.subtotal),
            "descuento": str(cotizacion.descuento),
            "impuesto": str(cotizacion.impuesto),
            "total": str(cotizacion.total),
            "observaciones": cotizacion.observaciones,
            "condiciones": cotizacion.condiciones,
        },
        "productos": [
            {
                "id": str(detalle.id),
                "producto_id": str(detalle.producto_id) if detalle.producto_id else None,
                "descripcion": detalle.descripcion,
                "cantidad": str(detalle.cantidad),
                "precio": str(detalle.precio),
                "descuento": str(detalle.descuento),
                "impuesto": str(detalle.impuesto),
                "total": str(detalle.total),
            }
            for detalle in detalles
        ],
    }
    
    
""" Secuencias ECF """

@app.post("/registrar-secuencia-ecf")
async def registrar_secuencia_ecf(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):
    try:
        token = str(
            payload.get("token") or ""
        ).strip()

        empresa_payload = str(
            payload.get("empresa_uuid") or ""
        ).strip()

        if not token:
            raise HTTPException(
                status_code=401,
                detail="Token requerido"
            )

        usuario_actual = await verificar_token(
            token,
            db
        )

        empresa_uuid = str(
            usuario_actual.empresa_uuid or ""
        ).strip()

        if not empresa_uuid:
            raise HTTPException(
                status_code=400,
                detail="El usuario no tiene una empresa asignada"
            )

        if empresa_payload != empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="La empresa no coincide con el usuario autenticado"
            )

        admin_result = await db.execute(
            select(func.count())
            .select_from(UsuarioRol)
            .join(
                Rol,
                Rol.id == UsuarioRol.rol_id
            )
            .where(
                UsuarioRol.usuario_id == usuario_actual.id,
                UsuarioRol.empresa_uuid == empresa_uuid,
                UsuarioRol.deleted_at.is_(None),
                Rol.empresa_uuid == empresa_uuid,
                Rol.deleted_at.is_(None),
                Rol.nivel == 1
            )
        )

        es_administrador = (
            admin_result.scalar() or 0
        ) > 0

        if not es_administrador:
            raise HTTPException(
                status_code=403,
                detail="No tienes permisos para registrar secuencias e-CF"
            )

        tipo_ecf = str(
            payload.get("tipo_ecf") or ""
        ).strip().upper()

        tipos_validos = {
            "E31",
            "E32",
            "E33",
            "E34",
            "E41",
            "E43",
            "E44",
            "E45",
            "E46",
            "E47"
        }

        if tipo_ecf not in tipos_validos:
            raise HTTPException(
                status_code=400,
                detail="Tipo de comprobante e-CF no válido"
            )

        try:
            numero_inicial = int(
                payload.get("numero_inicial")
            )

            numero_final = int(
                payload.get("numero_final")
            )

        except (TypeError, ValueError):
            raise HTTPException(
                status_code=400,
                detail="Los números de la secuencia no son válidos"
            )

        if (
            isinstance(payload.get("numero_inicial"), bool)
            or isinstance(payload.get("numero_final"), bool)
        ):
            raise HTTPException(
                status_code=400,
                detail="Los números de la secuencia no son válidos"
            )

        if (
            numero_inicial < 1
            or numero_inicial > 9999999999
        ):
            raise HTTPException(
                status_code=400,
                detail="El número inicial no es válido"
            )

        if (
            numero_final < numero_inicial
            or numero_final > 9999999999
        ):
            raise HTTPException(
                status_code=400,
                detail="El número final no es válido"
            )

        try:
            fecha_inicio = date.fromisoformat(
                str(payload.get("fecha_inicio") or "")
            )

            fecha_vencimiento = date.fromisoformat(
                str(payload.get("fecha_vencimiento") or "")
            )

        except (TypeError, ValueError):
            raise HTTPException(
                status_code=400,
                detail="Las fechas de la secuencia no son válidas"
            )

        if fecha_vencimiento < fecha_inicio:
            raise HTTPException(
                status_code=400,
                detail="La fecha de vencimiento no puede ser anterior a la fecha de inicio"
            )

        activo = payload.get("activo", True)

        if not isinstance(activo, bool):
            raise HTTPException(
                status_code=400,
                detail="El estado de la secuencia no es válido"
            )

        secuencia_existente = await db.execute(
            select(SecuenciaECF).where(
                SecuenciaECF.empresa_uuid == empresa_uuid,
                SecuenciaECF.tipo_ecf == tipo_ecf
            )
        )

        if secuencia_existente.scalar_one_or_none():
            raise HTTPException(
                status_code=409,
                detail=f"Ya existe una secuencia registrada para {tipo_ecf}"
            )

        nueva_secuencia = SecuenciaECF(
            empresa_uuid=empresa_uuid,
            tipo_ecf=tipo_ecf,
            prefijo=tipo_ecf,
            numero_inicial=numero_inicial,
            numero_final=numero_final,
            ultimo_numero=max(numero_inicial - 1, 0),
            fecha_inicio=fecha_inicio,
            fecha_vencimiento=fecha_vencimiento,
            activo=activo,
            sync_status="synced",
            version=1,
            deleted_at=None
        )

        db.add(nueva_secuencia)

        await db.flush()
        await db.commit()
        await db.refresh(nueva_secuencia)

        return {
            "ok": True,
            "message": "Secuencia e-CF registrada correctamente",
            "secuencia": {
                "id": str(nueva_secuencia.id),
                "empresa_uuid": nueva_secuencia.empresa_uuid,
                "tipo_ecf": nueva_secuencia.tipo_ecf,
                "prefijo": nueva_secuencia.prefijo,
                "numero_inicial": nueva_secuencia.numero_inicial,
                "numero_final": nueva_secuencia.numero_final,
                "ultimo_numero": nueva_secuencia.ultimo_numero,
                "fecha_inicio": (
                    nueva_secuencia.fecha_inicio.isoformat()
                    if nueva_secuencia.fecha_inicio else None
                ),
                "fecha_vencimiento": (
                    nueva_secuencia.fecha_vencimiento.isoformat()
                    if nueva_secuencia.fecha_vencimiento else None
                ),
                "activo": nueva_secuencia.activo,
                "sync_status": nueva_secuencia.sync_status,
                "version": nueva_secuencia.version,
                "created_at": (
                    nueva_secuencia.created_at.isoformat()
                    if nueva_secuencia.created_at else None
                ),
                "updated_at": (
                    nueva_secuencia.updated_at.isoformat()
                    if nueva_secuencia.updated_at else None
                )
            }
        }

    except HTTPException:
        await db.rollback()
        raise

    except IntegrityError:
        await db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Ya existe una secuencia para este tipo de comprobante en la empresa"
        )

    except Exception:
        await db.rollback()

        raise HTTPException(
            status_code=500,
            detail="Error registrando secuencia e-CF"
        )

@app.post("/consultar-secuencias-ecf")
async def consultar_secuencias_ecf(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):
    try:
        token = str(
            payload.get("token") or ""
        ).strip()

        empresa_payload = str(
            payload.get("empresa_uuid") or ""
        ).strip()

        if not token:
            raise HTTPException(
                status_code=401,
                detail="Token requerido"
            )

        usuario_actual = await verificar_token(
            token,
            db
        )

        empresa_uuid = str(
            usuario_actual.empresa_uuid or ""
        ).strip()

        if not empresa_uuid:
            raise HTTPException(
                status_code=400,
                detail="El usuario no tiene una empresa asignada"
            )

        if empresa_payload != empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="La empresa no coincide con el usuario autenticado"
            )

 
        busqueda = str(
            payload.get("busqueda") or ""
        ).strip()

        tipo_ecf = str(
            payload.get("tipo_ecf") or "Todos"
        ).strip().upper()

        estado = str(
            payload.get("estado") or "Todos"
        ).strip().lower()

        try:
            pagina = max(
                1,
                int(payload.get("pagina") or 1)
            )

            por_pagina = min(
                100,
                max(
                    1,
                    int(payload.get("porPagina") or 10)
                )
            )

        except (TypeError, ValueError):
            raise HTTPException(
                status_code=400,
                detail="Los parámetros de paginación no son válidos"
            )

        estados_validos = {
            "todos",
            "activas",
            "inactivas",
            "agotadas",
            "vencidas",
            "pendientes"
        }

        if estado not in estados_validos:
            raise HTTPException(
                status_code=400,
                detail="El filtro de estado no es válido"
            )

        hoy = datetime.now(
            ZoneInfo("America/Santo_Domingo")
        ).date()

  
        ultimo_numero_expr = func.coalesce(
            SecuenciaECF.ultimo_numero,
            0
        )

        proximo_numero_expr = func.greatest(
            SecuenciaECF.numero_inicial,
            ultimo_numero_expr + 1
        )

        vencimiento_no_superado = or_(
            SecuenciaECF.fecha_vencimiento.is_(None),
            SecuenciaECF.fecha_vencimiento >= hoy
        )

        inicio_no_futuro = or_(
            SecuenciaECF.fecha_inicio.is_(None),
            SecuenciaECF.fecha_inicio <= hoy
        )

        inicio_futuro = (
            SecuenciaECF.fecha_inicio > hoy
        )

        secuencia_agotada = (
            proximo_numero_expr >
            SecuenciaECF.numero_final
        )

        secuencia_disponible = (
            proximo_numero_expr <=
            SecuenciaECF.numero_final
        )


        consulta = select(SecuenciaECF).where(
            SecuenciaECF.empresa_uuid == empresa_uuid,
            SecuenciaECF.deleted_at.is_(None)
        )
        
        if tipo_ecf != "TODOS":
            consulta = consulta.where(
                SecuenciaECF.tipo_ecf == tipo_ecf
            )

        if busqueda:

            patron = f"%{busqueda}%"

            encf_proximo_expr = func.concat(
                SecuenciaECF.prefijo,
                func.lpad(
                    cast(proximo_numero_expr, String),
                    10,
                    "0"
                )
            )

            consulta = consulta.where(
                or_(
                    SecuenciaECF.tipo_ecf.ilike(patron),
                    SecuenciaECF.prefijo.ilike(patron),

                    cast(
                        SecuenciaECF.numero_inicial,
                        String
                    ).ilike(patron),

                    cast(
                        SecuenciaECF.numero_final,
                        String
                    ).ilike(patron),

                    cast(
                        SecuenciaECF.ultimo_numero,
                        String
                    ).ilike(patron),

                    cast(
                        SecuenciaECF.fecha_inicio,
                        String
                    ).ilike(patron),

                    cast(
                        SecuenciaECF.fecha_vencimiento,
                        String
                    ).ilike(patron),

                    encf_proximo_expr.ilike(patron)
                )
            )
        if estado == "activas":

            consulta = consulta.where(
                SecuenciaECF.activo.is_(True),
                vencimiento_no_superado,
                inicio_no_futuro,
                secuencia_disponible
            )

        elif estado == "inactivas":

            consulta = consulta.where(
                SecuenciaECF.activo.is_(False)
            )

        elif estado == "vencidas":

            consulta = consulta.where(
                SecuenciaECF.activo.is_(True),
                SecuenciaECF.fecha_vencimiento.is_not(None),
                SecuenciaECF.fecha_vencimiento < hoy
            )

        elif estado == "pendientes":

            consulta = consulta.where(
                SecuenciaECF.activo.is_(True),
                vencimiento_no_superado,
                inicio_futuro
            )

        elif estado == "agotadas":

            consulta = consulta.where(
                SecuenciaECF.activo.is_(True),
                vencimiento_no_superado,
                inicio_no_futuro,
                secuencia_agotada
            )

        resultado_total = await db.execute(
            select(func.count())
            .select_from(
                consulta.order_by(None).subquery()
            )
        )

        total = resultado_total.scalar_one() or 0

        resultado = await db.execute(
            consulta
            .order_by(
                SecuenciaECF.tipo_ecf.asc()
            )
            .offset(
                (pagina - 1) * por_pagina
            )
            .limit(por_pagina)
        )

        secuencias = resultado.scalars().all()

        datos = []

        for secuencia in secuencias:

            ultimo_numero = (
                secuencia.ultimo_numero or 0
            )

            proximo_numero = max(
                secuencia.numero_inicial,
                ultimo_numero + 1
            )

            agotada = (
                proximo_numero >
                secuencia.numero_final
            )

            numeros_disponibles = max(
                0,
                secuencia.numero_final - max(
                    ultimo_numero,
                    secuencia.numero_inicial - 1
                )
            )

            datos.append({
                "id": str(secuencia.id),

                "empresa_uuid": secuencia.empresa_uuid,

                "tipo_ecf": secuencia.tipo_ecf,
                "prefijo": secuencia.prefijo,

                "numero_inicial": secuencia.numero_inicial,
                "numero_final": secuencia.numero_final,
                "ultimo_numero": ultimo_numero,

                "proximo_numero": (
                    proximo_numero
                    if not agotada
                    else None
                ),

                "numeros_disponibles": numeros_disponibles,

                "fecha_inicio": (
                    secuencia.fecha_inicio.isoformat()
                    if secuencia.fecha_inicio
                    else None
                ),

                "fecha_vencimiento": (
                    secuencia.fecha_vencimiento.isoformat()
                    if secuencia.fecha_vencimiento
                    else None
                ),

                "activo": secuencia.activo,

                "agotada": agotada,

                "sync_status": secuencia.sync_status,
                "sync_cursor": secuencia.sync_cursor,
                "version": secuencia.version,

                "created_at": (
                    secuencia.created_at.isoformat()
                    if secuencia.created_at
                    else None
                ),

                "updated_at": (
                    secuencia.updated_at.isoformat()
                    if secuencia.updated_at
                    else None
                )
            })

        return {
            "ok": True,
            "total": total,
            "pagina": pagina,
            "porPagina": por_pagina,
            "secuencias": datos
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception as e:
        await db.rollback()

        print(
            "ERROR CONSULTANDO SECUENCIAS E-CF:",
            repr(e)
        )

        raise HTTPException(
            status_code=500,
            detail="Error consultando las secuencias e-CF"
        )


@app.get("/sync/productos/stock-snapshots")
async def productos_stock_snapshots(
    empresa_uuid: str,
    after_id: UUID | None = None,
    limit: int = 1000,
    authorization: str = Header(None),
    db: AsyncSession = Depends(get_db)
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Token de autenticación requerido"
        )

    token = authorization.replace("Bearer ", "", 1).strip()

    usuario_actual = await verificar_token(
        token,
        db
    )

    if usuario_actual.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Acceso denegado"
        )

    if limit < 1 or limit > 5000:
        raise HTTPException(
            status_code=400,
            detail="El límite debe estar entre 1 y 5000"
        )

    stock_snapshot_cursor = (
        select(
            func.max(HistorialStock.sync_cursor)
        )
        .where(
            HistorialStock.empresa_uuid == Producto.empresa_uuid,
            HistorialStock.producto_id == Producto.id
        )
        .correlate(Producto)
        .scalar_subquery()
    )

    query = select(
        Producto,
        func.coalesce(
            stock_snapshot_cursor,
            0
        ).label("stock_snapshot_cursor")
    ).where(
        Producto.empresa_uuid == empresa_uuid
    )

    if after_id is not None:
        query = query.where(
            Producto.id > after_id
        )

    query = query.order_by(
        Producto.id.asc()
    ).limit(
        limit + 1
    )

    result = await db.execute(query)

    filas = result.all()

    has_more = len(filas) > limit

    filas = filas[:limit]

    items = [
        {
            "id": str(producto.id),
            "empresa_uuid": producto.empresa_uuid,
            "stock": float(producto.stock or 0),
            "stock_snapshot_cursor": int(
                snapshot_cursor or 0
            )
        }
        for producto, snapshot_cursor in filas
    ]

    next_after_id = (
        items[-1]["id"]
        if has_more and items
        else None
    )

    print(
        "PRODUCTOS STOCK SNAPSHOTS:",
        {
            "empresa_uuid": empresa_uuid,
            "after_id": str(after_id) if after_id else None,
            "cantidad": len(items),
            "has_more": has_more
        }
    )

    return {
        "items": items,
        "has_more": has_more,
        "next_after_id": next_after_id
    }

@app.post("/asignar-ecf")
async def asignar_ecf(
    payload: dict,
    db: AsyncSession = Depends(get_db)
):
    try:
        token = str(payload.get("token") or "").strip()
        empresa_payload = str(payload.get("empresa_uuid") or "").strip()
        venta_id = str(payload.get("venta_id") or "").strip()
        tipo_ecf = str(payload.get("tipo_ecf") or "").strip().upper()

        if not token:
            raise HTTPException(
                status_code=401,
                detail="Token no proporcionado"
            )

        if not venta_id:
            raise HTTPException(
                status_code=400,
                detail="No se proporcionó el ID de la venta"
            )

        if not empresa_payload:
            raise HTTPException(
                status_code=400,
                detail="No se proporcionó la empresa"
            )

        tipos_permitidos = {
            "E31", "E32", "E33", "E34",
            "E41", "E43", "E44", "E45",
            "E46", "E47"
        }

        if tipo_ecf not in tipos_permitidos:
            raise HTTPException(
                status_code=400,
                detail="Tipo de e-CF no permitido"
            )

        usuario_actual = await verificar_token(token, db)

        empresa_uuid = str(
            usuario_actual.empresa_uuid or ""
        ).strip()

        if not empresa_uuid:
            raise HTTPException(
                status_code=400,
                detail="El usuario no tiene una empresa asignada"
            )

        if empresa_payload != empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="La empresa no corresponde al usuario autenticado"
            )

        # Una venta solamente puede tener una asignación.
        idempotency_key = f"venta:{venta_id}"

        print(
            f"[ECF] Solicitud de asignación: "
            f"empresa={empresa_uuid}, venta={venta_id}, tipo={tipo_ecf}"
        )

        # Serializa solicitudes simultáneas para la misma venta.
        await db.execute(
            text("""
                SELECT pg_advisory_xact_lock(
                    hashtextextended(:lock_key, 0)
                )
            """),
            {
                "lock_key": f"{empresa_uuid}:{idempotency_key}"
            }
        )

        # Primero comprobamos si la venta ya tiene un e-NCF.
        existente_result = await db.execute(
            text("""
                SELECT
                    a.id,
                    a.secuencia_id,
                    a.tipo_ecf,
                    a.numero,
                    a.encf,
                    a.estado,
                    s.fecha_vencimiento
                FROM ecf_asignaciones a
                INNER JOIN secuencias_ecf s
                    ON s.id = a.secuencia_id
                WHERE a.empresa_uuid = :empresa_uuid
                  AND a.idempotency_key = :idempotency_key
                LIMIT 1
            """),
            {
                "empresa_uuid": empresa_uuid,
                "idempotency_key": idempotency_key
            }
        )

        existente = existente_result.mappings().first()

        if existente:
            if existente["tipo_ecf"] != tipo_ecf:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "Esta venta ya tiene asignado un e-NCF "
                        "de otro tipo"
                    )
                )

            await db.commit()

            print(
                "[ECF] Recuperando asignación existente:",
                existente["encf"]
            )

            return {
                "ok": True,
                "existing": True,
                "asignacion_id": str(existente["id"]),
                "secuencia_id": str(existente["secuencia_id"]),
                "tipo_ecf": existente["tipo_ecf"],
                "numero": int(existente["numero"]),
                "encf": existente["encf"],
                "estado": existente["estado"],
                "fecha_vencimiento": (
                    existente["fecha_vencimiento"].isoformat()
                    if existente["fecha_vencimiento"]
                    else None
                )
            }

        # Obtener y bloquear la secuencia central.
        resultado = await db.execute(
            select(SecuenciaECF)
            .where(
                SecuenciaECF.empresa_uuid == empresa_uuid,
                SecuenciaECF.tipo_ecf == tipo_ecf,
                SecuenciaECF.activo.is_(True),
                SecuenciaECF.deleted_at.is_(None)
            )
            .with_for_update()
        )

        secuencia = resultado.scalar_one_or_none()

        if not secuencia:
            raise HTTPException(
                status_code=404,
                detail=f"No existe una secuencia activa para {tipo_ecf}"
            )

        # Comprobar fechas utilizando la zona horaria dominicana.
        hoy = datetime.now(
            ZoneInfo("America/Santo_Domingo")
        ).date()

        fecha_inicio = secuencia.fecha_inicio
        fecha_vencimiento = secuencia.fecha_vencimiento

        if fecha_inicio and fecha_inicio > hoy:
            raise HTTPException(
                status_code=409,
                detail=f"La secuencia {tipo_ecf} todavía no está vigente"
            )

        if not fecha_vencimiento or fecha_vencimiento < hoy:
            raise HTTPException(
                status_code=409,
                detail=f"La secuencia {tipo_ecf} está vencida o no tiene vencimiento configurado"
            )

        # Calcular el siguiente número disponible.
        numero_inicial = int(secuencia.numero_inicial)
        numero_final = int(secuencia.numero_final)
        ultimo_numero = int(secuencia.ultimo_numero or 0)

        siguiente = max(
            numero_inicial,
            ultimo_numero + 1
        )

        if siguiente > numero_final:
            raise HTTPException(
                status_code=409,
                detail=f"La secuencia {tipo_ecf} está agotada"
            )

        prefijo = str(secuencia.prefijo or "").strip()

        if not prefijo:
            raise HTTPException(
                status_code=409,
                detail=f"La secuencia {tipo_ecf} no tiene prefijo configurado"
            )

        encf = f"{prefijo}{str(siguiente).zfill(10)}"

        print("[ECF] Secuencia bloqueada:", secuencia.id)
        print("[ECF] Número que se asignará:", siguiente)
        print("[ECF] e-NCF:", encf)

        # Actualizar el contador de la secuencia.
        secuencia.ultimo_numero = siguiente
        secuencia.updated_at = datetime.now(ZoneInfo("UTC"))

        await db.flush()

        # Registrar la asignación.
        asignacion_result = await db.execute(
            text("""
                INSERT INTO ecf_asignaciones (
                    empresa_uuid,
                    secuencia_id,
                    tipo_ecf,
                    numero,
                    encf,
                    factura_uuid,
                    idempotency_key,
                    estado
                )
                VALUES (
                    :empresa_uuid,
                    :secuencia_id,
                    :tipo_ecf,
                    :numero,
                    :encf,
                    NULL,
                    :idempotency_key,
                    'asignado'
                )
                RETURNING id
            """),
            {
                "empresa_uuid": empresa_uuid,
                "secuencia_id": secuencia.id,
                "tipo_ecf": tipo_ecf,
                "numero": siguiente,
                "encf": encf,
                "idempotency_key": idempotency_key
            }
        )

        asignacion_id = asignacion_result.scalar_one()

        # Registrar historial.
        await db.execute(
            text("""
                INSERT INTO ecf_asignaciones_historial (
                    asignacion_id,
                    estado_anterior,
                    estado_nuevo,
                    detalle
                )
                VALUES (
                    :asignacion_id,
                    NULL,
                    'asignado',
                    :detalle
                )
            """),
            {
                "asignacion_id": asignacion_id,
                "detalle": f"e-NCF asignado a la venta {venta_id}"
            }
        )

        # Confirmar secuencia, asignación e historial juntos.
        await db.commit()

        print("[ECF] Asignación confirmada:", encf)

        return {
            "ok": True,
            "existing": False,
            "asignacion_id": str(asignacion_id),
            "secuencia_id": str(secuencia.id),
            "tipo_ecf": tipo_ecf,
            "numero": siguiente,
            "encf": encf,
            "estado": "asignado",
            "fecha_vencimiento": fecha_vencimiento.isoformat()
        }

    except HTTPException:
        await db.rollback()
        raise

    except IntegrityError as e:
        await db.rollback()

        print("[ECF] Error de integridad:", repr(e))

        raise HTTPException(
            status_code=409,
            detail="No se pudo completar la asignación por un conflicto de registros"
        )

    except Exception as e:
        await db.rollback()

        print("[ECF] ERROR ASIGNANDO E-CF:", repr(e))

        raise HTTPException(
            status_code=500,
            detail="Error interno asignando el e-NCF"
        )


""" Recepciones de la DGII """

# E-CF RECEPTION / LOCAL ARECF SIGNER
# ECF_RECEPCION_IMPLEMENTACION_V1
# ============================================================================
# Keep the existing /ws endpoint untouched: it is used by the normal sync layer.
# This separate WebSocket is reserved for the local certificate signer.

import asyncio as _ecf_asyncio
import base64 as _ecf_base64
import binascii as _ecf_binascii
import re as _ecf_re
import xml.etree.ElementTree as _ecf_et

_ECF_TIPOS_PERMITIDOS = {
    "E31",
    "E32",
    "E33",
    "E34",
    "E41",
    "E43",
    "E44",
    "E45",
    "E46",
    "E47"
}

_ECF_MAX_XML_BYTES = 10 * 1024 * 1024
_ECF_SIGNER_TIMEOUT = max(
    5,
    min(int(os.getenv("ECF_SIGNER_TIMEOUT_SECONDS", "18")), 45)
)

# One API process/worker is required for this in-memory WebSocket dispatcher.
# For multiple workers/instances, move this registry and request routing to Redis.
_ecf_firmadores: dict[str, dict[str, WebSocket]] = {}
_ecf_firmas_pendientes: dict[str, dict] = {}
_ecf_locks_documentos: dict[str, _ecf_asyncio.Lock] = {}


class _ECFFirmadorNoDisponible(Exception):
    pass


def _ecf_normalizar_rnc(valor) -> str:
    return _ecf_re.sub(r"\D", "", str(valor or ""))


def _ecf_local_name(tag: str) -> str:
    return str(tag or "").split("}")[-1].split(":")[-1].lower()


def _ecf_xml_text(root, nombre: str) -> str | None:
    esperado = nombre.lower()
    for elemento in root.iter():
        if _ecf_local_name(elemento.tag) == esperado:
            valor = (elemento.text or "").strip()
            if valor:
                return valor
    return None


def _ecf_xml_arecf_firmado_valido_en_estructura(xml_texto: str, datos: dict) -> tuple[int, int | None]:
    """Comprueba estructura/identidad del ARECF; la verificación criptográfica
    se realiza en Electron con validateXMLCertificate antes de devolverlo.
    """
    try:
        root = _ecf_et.fromstring(xml_texto.encode("utf-8"))
    except Exception as exc:
        raise ValueError("El firmador devolvió un XML ARECF ilegible") from exc

    if _ecf_local_name(root.tag) != "arecf":
        raise ValueError("El XML firmado no tiene raíz ARECF")

    valores = {
        "rncemisor": _ecf_xml_text(root, "rncemisor"),
        "rnccomprador": _ecf_xml_text(root, "rnccomprador"),
        "encf": _ecf_xml_text(root, "encf"),
        "estado": _ecf_xml_text(root, "estado"),
        "codigo": _ecf_xml_text(root, "codigomotivonorecibido"),
    }

    if _ecf_normalizar_rnc(valores["rncemisor"]) != datos["rnc_emisor"]:
        raise ValueError("El RNC emisor del ARECF no coincide con el documento")
    if _ecf_normalizar_rnc(valores["rnccomprador"]) != datos["rnc_comprador"]:
        raise ValueError("El RNC comprador del ARECF no coincide con la empresa receptora")
    if (valores["encf"] or "").upper() != datos["encf"]:
        raise ValueError("El e-NCF del ARECF no coincide con el documento")

    firma_encontrada = any(
        _ecf_local_name(elemento.tag) == "signature"
        for elemento in root.iter()
    )
    if not firma_encontrada:
        raise ValueError("El ARECF devuelto no contiene Signature")

    if valores["estado"] not in {"0", "1"}:
        raise ValueError("Estado ARECF no permitido")

    codigo = int(valores["codigo"]) if valores["codigo"] else None
    if valores["estado"] == "1" and codigo not in {1, 2, 3, 4}:
        raise ValueError("ARECF rechazado sin un código de motivo válido")
    if valores["estado"] == "0" and codigo is not None:
        raise ValueError("Un ARECF recibido no debe incluir motivo de no recibido")

    return int(valores["estado"]), codigo


_ECF_XMLDSIG_NS = "http://www.w3.org/2000/09/xmldsig#"

_ECF_ALGORITMOS_XMLDSIG = {
    "canonicalization": (
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
    ),
    "signature": (
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    ),
    "digest": (
        "http://www.w3.org/2001/04/xmlenc#sha256"
    ),
    "enveloped": (
        "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
    )
}


def _ecf_parser_seguro():

    return _ecf_lxml.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        remove_blank_text=False,
        recover=False,
        huge_tree=False
    )


def _ecf_cargar_certificados_pem(ruta, descripcion):

    archivo = Path(ruta)

    if not archivo.is_file():
        raise RuntimeError(
            f"No existe el archivo de certificados: {descripcion}"
        )

    contenido = archivo.read_bytes()

    bloques = _ecf_re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        contenido,
        flags=_ecf_re.DOTALL
    )

    if not bloques:
        raise RuntimeError(
            f"El archivo {descripcion} no contiene certificados PEM"
        )

    certificados = []

    for bloque in bloques:

        try:
            certificados.append(
                _ecf_x509.load_pem_x509_certificate(bloque)
            )

        except Exception as exc:
            raise RuntimeError(
                f"Certificado PEM inválido en {descripcion}"
            ) from exc

    return certificados


def _ecf_cargar_crls_pem(ruta):

    archivo = Path(ruta)

    if not archivo.is_file():
        raise RuntimeError(
            "No está configurado el archivo de revocación CRL"
        )

    contenido = archivo.read_bytes()

    bloques = _ecf_re.findall(
        rb"-----BEGIN (?:X509 CRL|CRL)-----.*?-----END (?:X509 CRL|CRL)-----",
        contenido,
        flags=_ecf_re.DOTALL
    )

    if not bloques:
        raise RuntimeError(
            "El archivo CRL no contiene listas de revocación PEM"
        )

    crls = []

    for bloque in bloques:

        try:
            crls.append(
                _ecf_x509.load_pem_x509_crl(bloque)
            )

        except Exception as exc:
            raise RuntimeError(
                "No se pudo interpretar una lista CRL"
            ) from exc

    return crls


def _ecf_validar_cadena_y_revocacion(
    certificado,
    certificados_embebidos,
    fecha_referencia
):

    ruta_raices = os.getenv(
        "ECF_TRUSTED_CA_BUNDLE",
        ""
    ).strip()

    ruta_intermedios = os.getenv(
        "ECF_INTERMEDIATE_CA_BUNDLE",
        ""
    ).strip()

    ruta_crl = os.getenv(
        "ECF_CRL_BUNDLE",
        ""
    ).strip()

    if not ruta_raices or not ruta_crl:
        raise RuntimeError(
            "Falta configurar ECF_TRUSTED_CA_BUNDLE o ECF_CRL_BUNDLE"
        )

    raices = _ecf_cargar_certificados_pem(
        ruta_raices,
        "autoridades certificadoras confiables"
    )

    crls = _ecf_cargar_crls_pem(ruta_crl)

    store = _ecf_crypto.X509Store()

    huellas_raices = set()

    for raiz in raices:

        try:
            restricciones = raiz.extensions.get_extension_for_class(
                _ecf_x509.BasicConstraints
            ).value

            if not restricciones.ca:
                raise RuntimeError(
                    "El almacén de confianza contiene un certificado que no es CA"
                )

            huella = raiz.fingerprint(
                _ecf_hashes.SHA256()
            )

            if huella in huellas_raices:
                continue

            huellas_raices.add(huella)

            store.add_cert(
                _ecf_crypto.X509.from_cryptography(raiz)
            )

        except RuntimeError:
            raise

        except Exception as exc:
            raise RuntimeError(
                "No se pudo cargar una autoridad certificadora confiable"
            ) from exc

    huellas_revocacion = set()

    for crl in crls:

        huella_crl = crl.fingerprint(
            _ecf_hashes.SHA256()
        )

        if huella_crl in huellas_revocacion:
            continue

        huellas_revocacion.add(huella_crl)

        try:
            store.add_crl(crl)

        except Exception as exc:
            raise RuntimeError(
                "No se pudo cargar una lista de revocación CRL"
            ) from exc

    if not crls:
        raise RuntimeError(
            "No hay listas de revocación disponibles"
        )

    store.set_flags(
        _ecf_crypto.X509StoreFlags.CRL_CHECK
        | _ecf_crypto.X509StoreFlags.CRL_CHECK_ALL
    )

    ahora_utc = datetime.now(timezone.utc)

    store.set_time(
        ahora_utc.replace(tzinfo=None)
    )

    huella_firmante = certificado.fingerprint(
        _ecf_hashes.SHA256()
    )

    certificados_intermedios = []

    if ruta_intermedios:

        certificados_intermedios.extend(
            _ecf_cargar_certificados_pem(
                ruta_intermedios,
                "certificados intermedios"
            )
        )

    certificados_intermedios.extend(
        certificados_embebidos
    )

    vistos = {
        huella_firmante,
        *huellas_raices
    }

    untrusted = []

    for intermedio in certificados_intermedios:

        huella = intermedio.fingerprint(
            _ecf_hashes.SHA256()
        )

        if huella in vistos:
            continue

        try:
            restricciones = intermedio.extensions.get_extension_for_class(
                _ecf_x509.BasicConstraints
            ).value

            if not restricciones.ca:
                continue

        except _ecf_x509.ExtensionNotFound:
            continue

        vistos.add(huella)

        untrusted.append(
            _ecf_crypto.X509.from_cryptography(intermedio)
        )

    try:

        contexto = _ecf_crypto.X509StoreContext(
            store,
            _ecf_crypto.X509.from_cryptography(certificado),
            untrusted
        )

        contexto.verify_certificate()

        cadena = contexto.get_verified_chain()

    except Exception as exc:
        raise ValueError(
            "La cadena de certificación no es confiable, "
            "el certificado está revocado o la CRL no es válida"
        ) from exc

    return {
        "cadena_valida": True,
        "revocacion_verificada_por_crl": True,
        "cantidad_certificados_cadena": len(cadena)
    }



def _ecf_verificar_firma_xml(contenido: bytes) -> dict:

    if not isinstance(contenido, bytes) or not contenido:
        raise ValueError(
            "El XML recibido está vacío o no es válido"
        )

    if len(contenido) > _ECF_MAX_XML_BYTES:
        raise ValueError(
            "El XML excede el tamaño máximo permitido"
        )

    if b"<!DOCTYPE" in contenido.upper() or b"<!ENTITY" in contenido.upper():
        raise ValueError(
            "El XML contiene declaraciones no permitidas"
        )

    try:
        contenido.decode("utf-8-sig")

        root = _ecf_lxml.fromstring(
            contenido,
            parser=_ecf_parser_seguro()
        )

    except UnicodeDecodeError as exc:
        raise ValueError(
            "El XML debe estar codificado en UTF-8"
        ) from exc

    except _ecf_lxml.XMLSyntaxError as exc:
        raise ValueError(
            "El XML recibido no tiene una estructura válida"
        ) from exc

    if root.getroottree().docinfo.doctype:
        raise ValueError(
            "No se permite DOCTYPE"
        )

    if _ecf_local_name(root.tag) != "ecf":
        raise ValueError(
            "El documento no tiene raíz ECF"
        )

    ns = {
        "ds": _ECF_XMLDSIG_NS
    }

    firmas = root.xpath(
        ".//ds:Signature",
        namespaces=ns
    )

    firmas_raiz = root.xpath(
        "./ds:Signature",
        namespaces=ns
    )

    if len(firmas) != 1 or len(firmas_raiz) != 1:
        raise ValueError(
            "El e-CF debe contener una única firma digital en la raíz"
        )

    signature = firmas[0]

    signed_info_nodes = signature.findall(
        "ds:SignedInfo",
        namespaces=ns
    )

    signature_value_nodes = signature.findall(
        "ds:SignatureValue",
        namespaces=ns
    )

    key_info_nodes = signature.findall(
        "ds:KeyInfo",
        namespaces=ns
    )

    if (
        len(signed_info_nodes) != 1
        or len(signature_value_nodes) != 1
        or len(key_info_nodes) != 1
    ):
        raise ValueError(
            "La estructura XMLDSig está incompleta"
        )

    signed_info = signed_info_nodes[0]

    signature_value = (
        signature_value_nodes[0].text or ""
    ).strip()

    if not signature_value:
        raise ValueError(
            "SignatureValue está vacío"
        )

    canonicalization_nodes = signed_info.findall(
        "ds:CanonicalizationMethod",
        namespaces=ns
    )

    signature_method_nodes = signed_info.findall(
        "ds:SignatureMethod",
        namespaces=ns
    )

    referencias = signed_info.findall(
        "ds:Reference",
        namespaces=ns
    )

    if (
        len(canonicalization_nodes) != 1
        or len(signature_method_nodes) != 1
        or len(referencias) != 1
    ):
        raise ValueError(
            "SignedInfo no cumple la estructura esperada"
        )

    canonicalization = canonicalization_nodes[0]
    signature_method = signature_method_nodes[0]

    if canonicalization.get("Algorithm") != (
        _ECF_ALGORITMOS_XMLDSIG["canonicalization"]
    ):
        raise ValueError(
            "CanonicalizationMethod no permitido"
        )

    if signature_method.get("Algorithm") != (
        _ECF_ALGORITMOS_XMLDSIG["signature"]
    ):
        raise ValueError(
            "El e-CF no utiliza RSA-SHA256"
        )

    referencia = referencias[0]

    if referencia.get("URI") != "":
        raise ValueError(
            "Reference URI debe estar vacío"
        )

    digest_methods = referencia.findall(
        "ds:DigestMethod",
        namespaces=ns
    )

    digest_values = referencia.findall(
        "ds:DigestValue",
        namespaces=ns
    )

    if len(digest_methods) != 1 or len(digest_values) != 1:
        raise ValueError(
            "La referencia no contiene DigestMethod y DigestValue válidos"
        )

    if digest_methods[0].get("Algorithm") != (
        _ECF_ALGORITMOS_XMLDSIG["digest"]
    ):
        raise ValueError(
            "El algoritmo DigestMethod debe utilizar SHA-256"
        )

    if not (digest_values[0].text or "").strip():
        raise ValueError(
            "DigestValue está vacío"
        )

    transforms = referencia.findall(
        "ds:Transforms/ds:Transform",
        namespaces=ns
    )

    algoritmos_transformacion = [
        transform.get("Algorithm")
        for transform in transforms
    ]

    if algoritmos_transformacion != [
        _ECF_ALGORITMOS_XMLDSIG["enveloped"]
    ]:
        raise ValueError(
            "La transformación de firma no corresponde al perfil esperado"
        )

    fecha_nodes = root.xpath(
        "//*[local-name()='FechaHoraFirma']"
    )

    if len(fecha_nodes) != 1:
        raise ValueError(
            "Debe existir una única FechaHoraFirma"
        )

    fecha_firma_raw = (
        fecha_nodes[0].text or ""
    ).strip()

    try:
        zona_dgii = timezone(
            timedelta(hours=-4)
        )

        fecha_firma = datetime.strptime(
            fecha_firma_raw,
            "%d-%m-%Y %H:%M:%S"
        ).replace(
            tzinfo=zona_dgii
        )

    except ValueError as exc:
        raise ValueError(
            "FechaHoraFirma debe tener formato dd-MM-AAAA HH:mm:ss"
        ) from exc

    ahora_local = datetime.now(zona_dgii)

    if fecha_firma > ahora_local:
        raise ValueError(
            "FechaHoraFirma es posterior a la fecha y hora actual"
        )

    fecha_firma_utc = fecha_firma.astimezone(
        timezone.utc
    )

    key_info = key_info_nodes[0]

    x509_data_nodes = key_info.findall(
        "ds:X509Data",
        namespaces=ns
    )

    if len(x509_data_nodes) != 1 or len(key_info) != 1:
        raise ValueError(
            "KeyInfo debe contener un único X509Data"
        )

    x509_data = x509_data_nodes[0]

    certificados_xml = x509_data.findall(
        "ds:X509Certificate",
        namespaces=ns
    )

    if not certificados_xml or len(certificados_xml) > 10:
        raise ValueError(
            "KeyInfo no contiene una cadena X.509 válida"
        )

    if len(x509_data) != len(certificados_xml):
        raise ValueError(
            "X509Data contiene elementos no permitidos"
        )

    certificados = []
    huellas = set()

    for elemento in certificados_xml:

        certificado_b64 = _ecf_re.sub(
            r"\s+",
            "",
            elemento.text or ""
        )

        if not certificado_b64:
            raise ValueError(
                "Existe un certificado vacío en X509Data"
            )

        try:
            certificado_der = _ecf_base64.b64decode(
                certificado_b64,
                validate=True
            )

            certificado = (
                _ecf_x509.load_der_x509_certificate(
                    certificado_der
                )
            )

        except Exception as exc:
            raise ValueError(
                "No se pudo interpretar un certificado X.509"
            ) from exc

        huella = certificado.fingerprint(
            _ecf_hashes.SHA256()
        )

        if huella not in huellas:
            huellas.add(huella)
            certificados.append(certificado)

    certificados_firmantes = []
    ultimo_error = None

    for candidato in certificados:

        clave_publica = candidato.public_key()

        if not isinstance(
            clave_publica,
            _ecf_rsa.RSAPublicKey
        ):
            continue

        try:
            uso = candidato.extensions.get_extension_for_class(
                _ecf_x509.KeyUsage
            ).value

            if not uso.digital_signature:
                continue

        except _ecf_x509.ExtensionNotFound:
            pass

        try:
            restricciones = candidato.extensions.get_extension_for_class(
                _ecf_x509.BasicConstraints
            ).value

            if restricciones.ca:
                continue

        except _ecf_x509.ExtensionNotFound:
            pass

        try:
            certificado_pem = candidato.public_bytes(
                _ecf_encoding.PEM
            )

            clave = _ecf_xmlsec.Key.from_memory(
                certificado_pem,
                _ecf_xmlsec.KeyFormat.CERT_PEM,
                None
            )

            contexto = _ecf_xmlsec.SignatureContext()

            contexto.enabled_reference_uris = (
                _ecf_xmlsec.constants.TransformUriTypeEmpty
            )

            contexto.key = clave

            contexto.verify(signature)

            certificados_firmantes.append(
                candidato
            )

        except Exception as exc:
            ultimo_error = exc

    if len(certificados_firmantes) != 1:
        raise ValueError(
            "La firma XMLDSig no es válida o no se pudo identificar "
            "un único certificado firmante"
        ) from ultimo_error

    certificado = certificados_firmantes[0]

    if hasattr(certificado, "not_valid_before_utc"):
        fecha_inicio = certificado.not_valid_before_utc
        fecha_vencimiento = certificado.not_valid_after_utc

    else:
        fecha_inicio = certificado.not_valid_before.replace(
            tzinfo=timezone.utc
        )

        fecha_vencimiento = certificado.not_valid_after.replace(
            tzinfo=timezone.utc
        )

    if not fecha_inicio <= fecha_firma_utc <= fecha_vencimiento:
        raise ValueError(
            "El certificado no estaba vigente en FechaHoraFirma"
        )

    atributos_sn = certificado.subject.get_attributes_for_oid(
        NameOID.SERIAL_NUMBER
    )

    if len(atributos_sn) != 1:
        raise ValueError(
            "El certificado no contiene un SN único del titular"
        )

    sn_titular = atributos_sn[0].value.strip()

    if not sn_titular:
        raise ValueError(
            "El SN del certificado está vacío"
        )

    certificados_adicionales = [
        otro
        for otro in certificados
        if otro.fingerprint(_ecf_hashes.SHA256())
        != certificado.fingerprint(_ecf_hashes.SHA256())
    ]

    resultado_cadena = (
        _ecf_validar_cadena_y_revocacion(
            certificado=certificado,
            certificados_embebidos=certificados_adicionales,
            fecha_referencia=fecha_firma_utc
        )
    )

    rnc_emisor = _ecf_normalizar_rnc(
        _ecf_xml_text(root, "RNCEmisor")
    )

    return {
        "firma_criptografica_valida": True,

        "cadena_certificacion_valida": (
            resultado_cadena["cadena_valida"]
        ),

        "revocacion_verificada": (
            resultado_cadena["revocacion_verificada_por_crl"]
        ),

        "cantidad_certificados_cadena": (
            resultado_cadena["cantidad_certificados_cadena"]
        ),

        "certificado_x509": certificado,

        "fingerprint_sha256": certificado.fingerprint(
            _ecf_hashes.SHA256()
        ).hex(),

        "serial_number": format(
            certificado.serial_number,
            "x"
        ),

        "subject_dn": certificado.subject.rfc4514_string(),

        "issuer_dn": certificado.issuer.rfc4514_string(),

        "sn_titular": sn_titular,

        "sn_normalizado": _ecf_re.sub(
            r"\D",
            "",
            sn_titular
        ),

        "rnc_emisor": rnc_emisor,

        "fecha_firma": fecha_firma.isoformat(),

        "certificado_vigente_en_fecha_firma": True
    }

def _ecf_validar_xsd_ecf(contenido: bytes, tipo_ecf: str):

    tipo_ecf = str(tipo_ecf or "").upper().strip()

    if tipo_ecf not in _ECF_TIPOS_PERMITIDOS:
        raise ValueError("Tipo de e-CF no permitido")

    ruta_xsd = (
        Path(__file__).resolve().parent
        / "dgii"
        / "xsd"
        / "ecf"
        / f"{tipo_ecf}-v1.0.xsd"
    )

    if not ruta_xsd.is_file():
        raise RuntimeError(
            f"No se encontró el XSD oficial para {tipo_ecf}"
        )

    parser = _ecf_parser_seguro()

    try:
        documento_xsd = _ecf_lxml.parse(
            str(ruta_xsd),
            parser
        )

        esquema = _ecf_lxml.XMLSchema(
            documento_xsd
        )

        documento = _ecf_lxml.fromstring(
            contenido,
            parser
        )

        esquema.assertValid(documento)

    except _ecf_lxml.DocumentInvalid as exc:

        error = esquema.error_log.last_error

        detalle = (
            str(error)
            if error
            else "El XML no cumple el XSD"
        )

        raise ValueError(
            f"e-CF no válido según el XSD {tipo_ecf}: {detalle}"
        ) from exc

    except _ecf_lxml.XMLSyntaxError as exc:
        raise ValueError(
            "No se pudo interpretar el XML para validar el XSD"
        ) from exc

    except _ecf_lxml.XMLSchemaParseError as exc:
        raise RuntimeError(
            f"El XSD {tipo_ecf} no pudo compilarse"
        ) from exc

    return True

@app.websocket("/ws/ecf-firma")
async def websocket_firmador_ecf(
    websocket: WebSocket,
    ticket: str = Query(..., min_length=20),
    db: AsyncSession = Depends(get_db),
):
    empresa_uuid = None
    dispositivo_uuid = None

    try:
        ticket_hash = sha256_hex(ticket)

        ticket_result = await db.execute(
            update(EcfFirmadorTicket)
            .where(
                EcfFirmadorTicket.ticket_hash == ticket_hash,
                EcfFirmadorTicket.consumed_at.is_(None),
                EcfFirmadorTicket.expires_at > func.now()
            )
            .values(
                consumed_at=func.now()
            )
            .returning(
                EcfFirmadorTicket.empresa_uuid,
                EcfFirmadorTicket.dispositivo_uuid
            )
        )

        ticket_row = ticket_result.mappings().first()

        await db.commit()

        if not ticket_row:
            await db.close()
            await websocket.close(
                code=1008,
                reason="Ticket inválido o expirado"
            )
            return

        empresa_uuid = str(ticket_row["empresa_uuid"])
        dispositivo_uuid = str(ticket_row["dispositivo_uuid"])

        dispositivo_result = await db.execute(
            select(EmpresaDispositivo.id).where(
                EmpresaDispositivo.empresa_uuid == empresa_uuid,
                EmpresaDispositivo.dispositivo_uuid == dispositivo_uuid,
                func.upper(EmpresaDispositivo.estado) == "APROBADO"
            ).limit(1)
        )

        dispositivo_id = dispositivo_result.scalar_one_or_none()

        if not dispositivo_id:
            await db.close()
            await websocket.close(
                code=1008,
                reason="Dispositivo no aprobado"
            )
            return

        # No mantener PostgreSQL ocupado durante la conexión.
        await db.close()

    except Exception as exc:
        logger.exception(
            "Error autenticando firmador ECF: %s",
            exc
        )

        try:
            await db.rollback()
            await db.close()
            await websocket.close(
                code=1011,
                reason="Error autenticando firmador"
            )
        except Exception:
            pass

        return

    await websocket.accept()

    empresa_connections = _ecf_firmadores.setdefault(
        empresa_uuid,
        {}
    )

    old_socket = empresa_connections.get(dispositivo_uuid)

    empresa_connections[dispositivo_uuid] = websocket

    if old_socket and old_socket is not websocket:
        try:
            await old_socket.close(
                code=4001,
                reason="Nueva conexión del mismo dispositivo"
            )
        except Exception:
            pass

    logger.info(
        "ECF signer connected empresa=%s dispositivo=%s",
        empresa_uuid,
        dispositivo_uuid
    )

    try:
        while True:
            mensaje = await websocket.receive_json()

            if not isinstance(mensaje, dict):
                continue

            tipo = mensaje.get("type")

            if tipo == "ping":
                await websocket.send_json({
                    "type": "pong"
                })
                continue

            if tipo != "resultado_firma_arecf":
                continue

            request_id = str(
                mensaje.get("request_id") or ""
            )

            pendiente = _ecf_firmas_pendientes.get(
                request_id
            )

            if not pendiente:
                continue

            if pendiente["websocket"] is not websocket:
                continue

            if pendiente["empresa_uuid"] != empresa_uuid:
                continue

            futuro = pendiente["future"]

            if not futuro.done():
                futuro.set_result(mensaje)

    except WebSocketDisconnect:
        pass

    except Exception as exc:
        logger.warning(
            "ECF signer websocket error empresa=%s: %s",
            empresa_uuid,
            exc
        )

    finally:
        actuales = _ecf_firmadores.get(
            empresa_uuid,
            {}
        )

        if actuales.get(dispositivo_uuid) is websocket:
            actuales.pop(dispositivo_uuid, None)

        if not actuales:
            _ecf_firmadores.pop(
                empresa_uuid,
                None
            )

        for pendiente in list(
            _ecf_firmas_pendientes.values()
        ):
            if pendiente["websocket"] is websocket:
                futuro = pendiente["future"]

                if not futuro.done():
                    futuro.set_exception(
                        ConnectionError(
                            "El firmador local se desconectó"
                        )
                    )

        logger.info(
            "ECF signer disconnected empresa=%s dispositivo=%s",
            empresa_uuid,
            dispositivo_uuid
        )





""" @app.post("/fe/aprobacioncomercial/api/ecf")
async def recibir_aprobacion_comercial(
    request: Request,
    xml: UploadFile = File(...),
    db: AsyncSession = Depends(get_db)
):
    _rate_limit(request, limiter_webhook)

    contenido = await xml.read(
        _ACECF_MAX_XML_BYTES + 1
    )

    if not contenido:
        raise HTTPException(
            status_code=400,
            detail="El archivo ACECF está vacío"
        )

    if len(contenido) > _ACECF_MAX_XML_BYTES:
        raise HTTPException(
            status_code=413,
            detail="El archivo ACECF supera el tamaño permitido"
        )

    contenido_mayus = contenido.upper()

    if (
        b"<!DOCTYPE" in contenido_mayus
        or b"<!ENTITY" in contenido_mayus
    ):
        raise HTTPException(
            status_code=400,
            detail="No se permiten declaraciones DTD ni entidades XML"
        )

    try:
        root, certificado_sn = (
            _acecf_validar_xsd_y_firma(contenido)
        )

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc)
        )

    except RuntimeError as exc:
        logger.exception("Error de configuración ACECF")
        raise HTTPException(
            status_code=503,
            detail=str(exc)
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    detalle = next(
        (
            elemento
            for elemento in list(root)
            if _ecf_local_name(elemento.tag)
            == "detalleaprobacioncomercial"
        ),
        None
    )

    if detalle is None:
        raise HTTPException(
            status_code=400,
            detail="Falta DetalleAprobacionComercial"
        )

    version = _acecf_texto_directo(
        detalle,
        "Version"
    )

    rnc_emisor = _ecf_normalizar_rnc(
        _acecf_texto_directo(detalle, "RNCEmisor")
    )

    rnc_comprador = _ecf_normalizar_rnc(
        _acecf_texto_directo(detalle, "RNCComprador")
    )

    encf = str(
        _acecf_texto_directo(detalle, "eNCF") or ""
    ).strip().upper()

    fecha_emision_raw = _acecf_texto_directo(
        detalle,
        "FechaEmision"
    )

    monto_total_raw = str(
        _acecf_texto_directo(detalle, "MontoTotal") or ""
    ).strip()

    estado_raw = _acecf_texto_directo(
        detalle,
        "Estado"
    )

    motivo = _acecf_texto_directo(
        detalle,
        "DetalleMotivoRechazo"
    )

    fecha_aprobacion_raw = _acecf_texto_directo(
        detalle,
        "FechaHoraAprobacionComercial"
    )

    if version != "1.0":
        raise HTTPException(
            status_code=400,
            detail="Versión ACECF no reconocida"
        )

    if len(rnc_emisor) not in (9, 11):
        raise HTTPException(
            status_code=400,
            detail="RNCEmisor inválido"
        )

    if len(rnc_comprador) not in (9, 11):
        raise HTTPException(
            status_code=400,
            detail="RNCComprador inválido"
        )

    if not _ecf_re.fullmatch(
        r"E(?:31|32|33|34|41|43|44|45|46|47)\d{10}",
        encf
    ):
        raise HTTPException(
            status_code=400,
            detail="e-NCF inválido"
        )

    if (
        not monto_total_raw
        or len(monto_total_raw) > 18
        or not _ecf_re.fullmatch(
            r"\d+(?:\.\d+)?",
            monto_total_raw
        )
    ):
        raise HTTPException(
            status_code=400,
            detail="MontoTotal inválido"
        )

    try:
        monto_decimal = Decimal(
            monto_total_raw
        )

        fecha_emision = datetime.strptime(
            fecha_emision_raw or "",
            "%d-%m-%Y"
        ).date()

        fecha_hora_aprobacion = datetime.strptime(
            fecha_aprobacion_raw or "",
            "%d-%m-%Y %H:%M:%S"
        )

    except (InvalidOperation, ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail="Fecha o monto del ACECF inválido"
        )

    if not monto_decimal.is_finite() or monto_decimal < 0:
        raise HTTPException(
            status_code=400,
            detail="MontoTotal fuera del rango permitido"
        )

    try:
        estado_comercial = int(
            estado_raw or ""
        )

    except (TypeError, ValueError):
        raise HTTPException(
            status_code=400,
            detail="Estado comercial inválido"
        )

    if estado_comercial not in (1, 2):
        raise HTTPException(
            status_code=400,
            detail="Estado debe ser 1 o 2"
        )

    if estado_comercial == 2:
        if not motivo or len(motivo) > 250:
            raise HTTPException(
                status_code=400,
                detail="El rechazo requiere un motivo de hasta 250 caracteres"
            )

    empresa_result = await db.execute(
        select(Company).where(
            func.regexp_replace(
                func.coalesce(Company.rnc, ""),
                "[^0-9]",
                "",
                "g"
            ) == rnc_emisor
        )
    )

    empresa = empresa_result.scalars().first()

    if not empresa:
        raise HTTPException(
            status_code=400,
            detail="RNCEmisor no corresponde a una empresa registrada en FactuPlus"
        )

    empresa_uuid = str(empresa.uuid)

    xml_sha256 = hashlib.sha256(
        contenido
    ).hexdigest()

    try:
        existente_result = await db.execute(
            select(EcfAprobacionComercial).where(
                EcfAprobacionComercial.empresa_uuid == empresa_uuid,
                EcfAprobacionComercial.encf == encf
            ).with_for_update()
        )

        existente = existente_result.scalar_one_or_none()

        if existente:
            if existente.xml_sha256 == xml_sha256:
                return Response(status_code=200)

            raise HTTPException(
                status_code=400,
                detail="Ya existe una aprobación o rechazo diferente para este e-NCF"
            )

        aprobacion = EcfAprobacionComercial(
            empresa_uuid=empresa_uuid,
            rnc_emisor=rnc_emisor,
            rnc_comprador=rnc_comprador,
            encf=encf,
            fecha_emision=fecha_emision,
            monto_total=monto_total_raw,
            estado_comercial=estado_comercial,
            detalle_motivo_rechazo=motivo,
            fecha_hora_aprobacion=fecha_hora_aprobacion,
            xml_original=contenido.decode("utf-8-sig"),
            xml_sha256=xml_sha256,
            certificado_sn=certificado_sn,
            xsd_validado=True,
            firma_validada=True,
            factura_verificada=None,
            estado_validacion="pendiente_cruce_factura"
        )

        db.add(aprobacion)

        await db.commit()

        logger.info(
            "ACECF recibido empresa=%s encf=%s estado=%s",
            empresa_uuid,
            encf,
            estado_comercial
        )

        return Response(status_code=200)

    except HTTPException:
        await db.rollback()
        raise

    except IntegrityError:
        await db.rollback()

        existente_result = await db.execute(
            select(EcfAprobacionComercial).where(
                EcfAprobacionComercial.empresa_uuid == empresa_uuid,
                EcfAprobacionComercial.encf == encf
            )
        )

        existente = existente_result.scalar_one_or_none()

        if existente and existente.xml_sha256 == xml_sha256:
            return Response(status_code=200)

        raise HTTPException(
            status_code=400,
            detail="Conflicto: ya existe otra aprobación para este e-NCF"
        )

    except Exception:
        await db.rollback()

        logger.exception(
            "Error recibiendo ACECF empresa=%s encf=%s",
            empresa_uuid,
            encf
        )

        raise HTTPException(
            status_code=500,
            detail="No se pudo procesar la aprobación comercial"
        )
    """  
    
""" Manejos de certificados """

_ECF_CERT_MAX_BYTES = 5 * 1024 * 1024


@app.post("/ecf/certificados", status_code=201)
async def subir_certificado_ecf(
    request: Request,
    certificado: UploadFile = File(...),
    cert_password: str = Form(
        ...,
        min_length=1,
        max_length=512
    ),
    authorization: str = Header(default=""),
    db: AsyncSession = Depends(get_db)
):
    _rate_limit(request, limiter_sensitive)

    partes = authorization.strip().split(" ", 1)

    if (
        len(partes) != 2
        or partes[0].lower() != "bearer"
        or not partes[1].strip()
    ):
        raise HTTPException(
            status_code=401,
            detail="Token de autenticación requerido"
        )

    usuario = await verificar_token(partes[1].strip(), db)

    empresa_uuid = str(usuario.empresa_uuid or "").strip()

    if not empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="El usuario no tiene una empresa asignada"
        )

    try:
        empresa_uuid_db = uuid.UUID(empresa_uuid)
    except ValueError:
        raise HTTPException(
            status_code=403,
            detail="El identificador de empresa no es válido"
        )

    if not usuario.id:
        raise HTTPException(
            status_code=401,
            detail="No se pudo identificar al usuario"
        )

    empresa_result = await db.execute(
        select(Company).where(
            Company.uuid == empresa_uuid
        )
    )

    empresa = empresa_result.scalar_one_or_none()

    if not empresa:
        raise HTTPException(
            status_code=404,
            detail="No se encontró la empresa"
        )

    rnc_empresa = re.sub(
        r"\D",
        "",
        str(empresa.rnc or "")
    )

    if len(rnc_empresa) not in (9, 11):
        raise HTTPException(
            status_code=422,
            detail="La empresa no tiene un RNC o cédula válido registrado"
        )

    filename = str(certificado.filename or "").lower()

    if not filename.endswith((".p12", ".pfx")):
        raise HTTPException(
            status_code=415,
            detail="Solo se permiten certificados PKCS#12 (.p12 o .pfx)"
        )

    certificado_bytes = await certificado.read(
        _ECF_CERT_MAX_BYTES + 1
    )

    await certificado.close()

    if not certificado_bytes:
        raise HTTPException(
            status_code=400,
            detail="El certificado está vacío"
        )

    if len(certificado_bytes) > _ECF_CERT_MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail="El certificado supera el tamaño permitido"
        )

    try:
        private_key, cert, cadena = load_key_and_certificates(
            certificado_bytes,
            cert_password.encode("utf-8")
        )

    except Exception:
        raise HTTPException(
            status_code=422,
            detail="No se pudo abrir el certificado. Verifica el archivo y su contraseña"
        )

    if not private_key or not cert:
        raise HTTPException(
            status_code=422,
            detail="El PKCS#12 debe contener un certificado y una clave privada"
        )

    try:
        clave_publica_privada = private_key.public_key().public_bytes(
            Encoding.DER,
            PublicFormat.SubjectPublicKeyInfo
        )

        clave_publica_certificado = cert.public_key().public_bytes(
            Encoding.DER,
            PublicFormat.SubjectPublicKeyInfo
        )

        if clave_publica_privada != clave_publica_certificado:
            raise HTTPException(
                status_code=422,
                detail="La clave privada no corresponde al certificado"
            )

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=422,
            detail="No se pudo verificar la correspondencia criptográfica"
        )

    serial_attributes = cert.subject.get_attributes_for_oid(
        NameOID.SERIAL_NUMBER
    )

    if not serial_attributes:
        raise HTTPException(
            status_code=422,
            detail="El certificado no contiene el atributo serialNumber"
        )

    rnc_certificado = re.sub(
        r"\D",
        "",
        serial_attributes[0].value
    )

    if rnc_certificado != rnc_empresa:
        raise HTTPException(
            status_code=422,
            detail="El titular del certificado no corresponde al RNC de la empresa"
        )

    ahora = datetime.now(timezone.utc)

    fecha_inicio = cert.not_valid_before_utc
    fecha_vencimiento = cert.not_valid_after_utc

    if ahora < fecha_inicio or ahora > fecha_vencimiento:
        raise HTTPException(
            status_code=422,
            detail="El certificado está fuera de su período de validez"
        )

    fingerprint = cert.fingerprint(
        hashes.SHA256()
    ).hex()

    certificado_uuid = uuid.uuid4()
    certificado_id = str(certificado_uuid)

    try:
        duplicado = await db.scalar(
            select(EcfCertificado.id).where(
                EcfCertificado.empresa_uuid == empresa_uuid_db,
                EcfCertificado.fingerprint_sha256 == fingerprint
            ).limit(1)
        )

        if duplicado:
            raise HTTPException(
                status_code=409,
                detail="Este certificado ya está registrado"
            )

        datos_cifrados = _ecf_cifrar_certificado(
            certificado_bytes=certificado_bytes,
            cert_password=cert_password,
            empresa_uuid=str(empresa_uuid_db),
            certificado_id=certificado_id
        )

        registro = EcfCertificado(
            id=certificado_uuid,
            empresa_uuid=empresa_uuid_db,
            fingerprint_sha256=fingerprint,
            serial_number=format(cert.serial_number, "x"),
            subject_dn=cert.subject.rfc4514_string(),
            issuer_dn=cert.issuer.rfc4514_string(),
            valid_from=fecha_inicio,
            valid_to=fecha_vencimiento,
            payload_cifrado=datos_cifrados["payload_cifrado"],
            clave_cifrada=datos_cifrados["clave_cifrada"],
            nonce=datos_cifrados["nonce"],
            proveedor_claves=datos_cifrados["proveedor_claves"],
            referencia_clave=datos_cifrados["referencia_clave"],
            version_cifrado=datos_cifrados["version_cifrado"],
            estado="pendiente_validacion",
            creado_por=usuario.id
        )

        db.add(registro)

        await db.commit()

    except HTTPException:
        await db.rollback()
        raise

    except IntegrityError:
        await db.rollback()

        logger.exception(
            "[ECF CERTIFICADOS] Conflicto de integridad empresa=%s",
            empresa_uuid
        )

        raise HTTPException(
            status_code=409,
            detail="El certificado ya está registrado o existe un conflicto"
        )

    except RuntimeError:
        await db.rollback()

        logger.exception(
            "[ECF CERTIFICADOS] Error de configuración de cifrado"
        )

        raise HTTPException(
            status_code=503,
            detail="El servicio de cifrado no está configurado"
        )

    except Exception:
        await db.rollback()

        logger.exception(
            "[ECF CERTIFICADOS] Error guardando certificado empresa=%s",
            empresa_uuid
        )

        raise HTTPException(
            status_code=500,
            detail="No se pudo registrar el certificado"
        )

    return {
        "ok": True,
        "mensaje": "Certificado recibido y almacenado cifrado",
        "id": certificado_id,
        "fingerprint_sha256": fingerprint,
        "estado": "pendiente_validacion",
        "certificado": {
            "id": certificado_id,
            "fingerprint_sha256": fingerprint,
            "serial_number": format(cert.serial_number, "x"),
            "titular": cert.subject.rfc4514_string(),
            "fecha_vencimiento": fecha_vencimiento.isoformat(),
            "estado": "pendiente_validacion"
        }
    }

@app.post("/ecf/certificados/{certificado_id}/validar")
async def validar_certificado_ecf(
    certificado_id: str,
    request: Request,
    authorization: str = Header(default=""),
    db: AsyncSession = Depends(get_db)
):
    _rate_limit(request, limiter_sensitive)

    partes = authorization.strip().split(" ", 1)

    if (
        len(partes) != 2
        or partes[0].lower() != "bearer"
        or not partes[1].strip()
    ):
        raise HTTPException(
            status_code=401,
            detail="Token de autenticación requerido"
        )

    usuario = await verificar_token(
        partes[1].strip(),
        db
    )

    try:
        certificado_uuid = uuid.UUID(certificado_id)
        empresa_uuid = uuid.UUID(str(usuario.empresa_uuid))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(
            status_code=400,
            detail="Identificadores no válidos"
        )

    registro = await db.scalar(
        select(EcfCertificado).where(
            EcfCertificado.id == certificado_uuid
        )
    )

    if not registro or registro.empresa_uuid != empresa_uuid:
        raise HTTPException(
            status_code=404,
            detail="No se encontró el certificado de esta empresa"
        )

    if registro.estado != "pendiente_validacion":
        raise HTTPException(
            status_code=409,
            detail=f"El certificado tiene el estado: {registro.estado}"
        )

    try:
        certificado_bytes, cert_password = (
            _ecf_descifrar_certificado(registro)
        )

        private_key, cert, cadena = load_key_and_certificates(
            certificado_bytes,
            cert_password.encode("utf-8")
        )

        if not private_key or not cert:
            raise ValueError(
                "El PKCS#12 no contiene certificado y clave privada"
            )

        clave_publica_privada = (
            private_key.public_key().public_bytes(
                Encoding.DER,
                PublicFormat.SubjectPublicKeyInfo
            )
        )

        clave_publica_certificado = (
            cert.public_key().public_bytes(
                Encoding.DER,
                PublicFormat.SubjectPublicKeyInfo
            )
        )

        if clave_publica_privada != clave_publica_certificado:
            raise ValueError(
                "La clave privada no corresponde al certificado"
            )

        fingerprint = cert.fingerprint(
            hashes.SHA256()
        ).hex()

        if fingerprint.lower() != registro.fingerprint_sha256.lower():
            raise ValueError(
                "La huella digital no coincide con el registro"
            )

        serial = format(cert.serial_number, "x")

        if serial.lower() != registro.serial_number.lower():
            raise ValueError(
                "El número de serie no coincide con el registro"
            )

        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()

        if subject != registro.subject_dn:
            raise ValueError(
                "El titular del certificado no coincide con el registro"
            )

        if issuer != registro.issuer_dn:
            raise ValueError(
                "El emisor del certificado no coincide con el registro"
            )

        ahora = datetime.now(timezone.utc)

        fecha_inicio = cert.not_valid_before_utc
        fecha_vencimiento = cert.not_valid_after_utc

        if ahora < fecha_inicio:
            raise ValueError(
                "El certificado todavía no está vigente"
            )

        if ahora > fecha_vencimiento:
            raise ValueError(
                "El certificado está vencido"
            )

        serial_attributes = cert.subject.get_attributes_for_oid(
            NameOID.SERIAL_NUMBER
        )

        if not serial_attributes:
            raise ValueError(
                "El certificado no contiene serialNumber del titular"
            )
            
                # Reemplazar cualquier certificado activo anterior de esta empresa
        await db.execute(
            update(EcfCertificado)
            .where(
                EcfCertificado.empresa_uuid == empresa_uuid,
                EcfCertificado.estado == "activo",
                EcfCertificado.id != registro.id
            )
            .values(estado="reemplazado")
        )

        await db.flush()

        # Activar el certificado recién validado
        registro.estado = "activo"

        await db.commit()

        return {
            "ok": True,
            "mensaje": "Validación criptográfica superada",
            "certificado": {
                "id": str(registro.id),
                "fingerprint_sha256": fingerprint,
                "serial_number": serial,
                "titular": subject,
                "emisor": issuer,
                "fecha_inicio": fecha_inicio.isoformat(),
                "fecha_vencimiento": fecha_vencimiento.isoformat()
            },
            "comprobaciones": {
                "descifrado": True,
                "pkcs12": True,
                "clave_privada_coincide": True,
                "huella_digital_coincide": True,
                "numero_serie_coincide": True,
                "titular_coincide": True,
                "emisor_coincide": True,
                "vigencia": True,
                "cadena_certificacion": "pendiente",
                "revocacion": "pendiente",
                "autenticacion_dgii": "pendiente"
            },
            "estado": "pendiente_validacion"
        }

    except HTTPException:
        raise

    except RuntimeError:
        logger.exception(
            "[ECF VALIDACION] Error de configuración certificado=%s",
            certificado_id
        )

        raise HTTPException(
            status_code=503,
            detail="No está disponible la configuración de cifrado"
        )

    except Exception:
        logger.exception(
            "[ECF VALIDACION] Falló validación certificado=%s empresa=%s",
            certificado_id,
            empresa_uuid
        )

        raise HTTPException(
            status_code=422,
            detail="No se pudo validar criptográficamente el certificado almacenado"
        )
                          
""" WEBSCOKER """
clientes_ws = {}


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    origin = websocket.headers.get("origin")
    authorization = websocket.headers.get("authorization", "")
    bearer_match = re.fullmatch(r"Bearer\s+(\S+)", authorization, re.IGNORECASE)
    bearer_token = bearer_match.group(1) if bearer_match else None
    cookie_token = websocket.cookies.get(web_access_cookie_name())
    client_type = "desktop" if bearer_token else "web" if cookie_token else "unknown"
    requested_empresa = websocket.query_params.get("empresa_uuid", "")
    origin_log = origin[:200] if origin else "-"
    empresa_log = requested_empresa[:36] if requested_empresa else "-"

    async def rechazar(motivo: str):
        logger.warning(
            "websocket_rejected reason=%s client=%s empresa=%s origin=%s "
            "authorization_present=%s authorization_bearer=%s origin_present=%s",
            motivo,
            client_type,
            empresa_log,
            origin_log,
            bool(authorization),
            bearer_token is not None,
            origin is not None,
        )
        await websocket.close(
            code=1008,
            reason="Autenticación WebSocket rechazada",
        )

    logger.info(
        "websocket_handshake client=%s empresa=%s authorization_present=%s "
        "authorization_bearer=%s origin_present=%s",
        client_type,
        empresa_log,
        bool(authorization),
        bearer_token is not None,
        origin is not None,
    )

    if authorization and not bearer_token:
        await rechazar("authorization_header_invalid")
        return

    if origin is None and not bearer_token:
        await rechazar("origin_missing")
        return

    if origin is not None and (
        not ALLOWED_ORIGINS or origin not in ALLOWED_ORIGINS
    ):
        await rechazar("origin_not_allowed")
        return

    if bearer_token and cookie_token:
        await rechazar("ambiguous_credentials")
        return

    access_token = bearer_token or cookie_token
    if not access_token:
        await rechazar("credentials_missing")
        return

    session_id = None
    try:
        claims = jwt.decode(
            access_token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
        )
    except ExpiredSignatureError:
        await rechazar("jwt_expired")
        return
    except JWTError:
        await rechazar("jwt_invalid")
        return

    try:
        if not isinstance(claims, dict):
            raise TypeError("JWT claims must be an object")
        if "exp" not in claims:
            await rechazar("jwt_expiration_missing")
            return

        if bearer_token:
            if (
                claims.get("sid") is not None
                or claims.get("typ") is not None
                or not claims.get("usuario")
            ):
                await rechazar("desktop_token_type_invalid")
                return
        else:
            if claims.get("typ") != "access":
                await rechazar("web_token_type_invalid")
                return
            session_id = uuid.UUID(str(claims.get("sid", "")))

        user_id = uuid.UUID(str(claims.get("user_id", "")))
        token_empresa_uuid = str(
            uuid.UUID(str(claims.get("empresa_uuid", "")))
        )
    except (KeyError, TypeError, ValueError):
        await rechazar("jwt_claims_invalid")
        return

    try:
        empresa_uuid = str(uuid.UUID(requested_empresa))
    except (TypeError, ValueError):
        await rechazar("company_uuid_invalid")
        return

    try:
        async with AsyncSessionLocal() as db:
            web_session = (
                await db.get(WebSession, session_id)
                if session_id is not None
                else None
            )
            user = await db.get(User, user_id)

            if session_id is not None:
                if not web_session or web_session.user_id != user_id:
                    await rechazar("web_session_missing")
                    return
                if web_session.revoked_at is not None:
                    await rechazar("web_session_revoked")
                    return
                if (
                    web_session.last_activity_at
                    <= datetime.now(timezone.utc) - WEB_IDLE_TIMEOUT
                ):
                    await rechazar("web_session_expired")
                    return

            if not user or not user.activo or user.deleted_at is not None:
                await rechazar("user_inactive_or_missing")
                return

            if (
                not user.empresa_uuid
                or str(user.empresa_uuid).lower() != token_empresa_uuid
            ):
                await rechazar("company_not_authorized")
                return
            if token_empresa_uuid != empresa_uuid:
                await rechazar("company_not_authorized")
                return

        await websocket.accept()

        if empresa_uuid not in clientes_ws:
            clientes_ws[empresa_uuid] = set()

        clientes_ws[empresa_uuid].add(websocket)
        logger.info(
            "websocket_connected client=%s empresa=%s",
            client_type,
            empresa_uuid,
        )

        while True:
            mensaje = await asyncio.wait_for(
                websocket.receive_text(),
                timeout=60,
            )
            try:
                data = json.loads(mensaje)
            except json.JSONDecodeError:
                data = None

            async with AsyncSessionLocal() as db:
                web_session = (
                    await db.get(WebSession, session_id)
                    if session_id is not None
                    else None
                )
                user = await db.get(User, user_id)

                motivo_cierre = None
                if not user or not user.activo or user.deleted_at is not None:
                    motivo_cierre = "user_inactive_or_missing"
                elif (
                    not user.empresa_uuid
                    or str(user.empresa_uuid).lower() != empresa_uuid
                ):
                    motivo_cierre = "company_not_authorized"
                if session_id is not None:
                    if not web_session or web_session.user_id != user_id:
                        motivo_cierre = motivo_cierre or "web_session_missing"
                    elif web_session.revoked_at is not None:
                        motivo_cierre = motivo_cierre or "web_session_revoked"
                    elif (
                        web_session.last_activity_at
                        <= datetime.now(timezone.utc) - WEB_IDLE_TIMEOUT
                    ):
                        motivo_cierre = motivo_cierre or "web_session_expired"

                    if (
                        motivo_cierre is None
                        and isinstance(data, dict)
                        and data.get("tipo") == "ping"
                        and web_session.last_activity_at
                        <= datetime.now(timezone.utc)
                        - WEB_ACTIVITY_TOUCH_INTERVAL
                    ):
                        await db.execute(
                            update(WebSession)
                            .where(
                                WebSession.id == session_id,
                                WebSession.revoked_at.is_(None),
                                WebSession.last_activity_at
                                > datetime.now(timezone.utc) - WEB_IDLE_TIMEOUT,
                                WebSession.last_activity_at
                                <= datetime.now(timezone.utc)
                                - WEB_ACTIVITY_TOUCH_INTERVAL,
                            )
                            .values(last_activity_at=datetime.now(timezone.utc))
                        )
                        await db.commit()

            if motivo_cierre is not None:
                logger.warning(
                    "websocket_closed reason=%s client=%s empresa=%s",
                    motivo_cierre,
                    client_type,
                    empresa_uuid,
                )
                await websocket.close(
                    code=1008,
                    reason="Sesión expirada o revocada",
                )
                break

            if isinstance(data, dict) and data.get("tipo") == "ping":
                await websocket.send_json({"tipo": "pong"})

    except WebSocketDisconnect:
        logger.info(
            "websocket_disconnected client=%s empresa=%s",
            client_type,
            empresa_uuid,
        )
    except asyncio.TimeoutError:
        logger.warning(
            "websocket_closed reason=heartbeat_timeout client=%s empresa=%s",
            client_type,
            empresa_uuid,
        )
        await websocket.close(code=1001, reason="Heartbeat expirado")
    finally:
        clientes_ws.get(empresa_uuid, set()).discard(websocket)

        if empresa_uuid in clientes_ws and not clientes_ws[empresa_uuid]:
            del clientes_ws[empresa_uuid]
        
async def enviar_evento(
    empresa_uuid,
    evento
):

    desconectados = set()

    for websocket in clientes_ws.get(
        empresa_uuid,
        set()
    ).copy():

        try:

            await websocket.send_json(
                evento
            )

        except Exception:

            desconectados.add(
                websocket
            )

    for websocket in desconectados:

        clientes_ws.get(
            empresa_uuid,
            set()
        ).discard(websocket)
        
async def _ecf_firmar_arecf_servidor(
    db: AsyncSession,
    empresa_uuid: str,
    rnc_emisor: str,
    rnc_comprador: str,
    encf: str,
    estado: int,
    codigo_motivo: int | None = None
) -> bytes:

    import uuid

    from pathlib import Path
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo

    from cryptography.hazmat.primitives import hashes

    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        PrivateFormat,
        NoEncryption,
        PublicFormat
    )

    from cryptography.hazmat.primitives.serialization.pkcs12 import (
        load_key_and_certificates
    )

    from cryptography.hazmat.primitives.asymmetric import rsa

    # --------------------------------------------------
    # VALIDACIONES INICIALES
    # --------------------------------------------------

    if estado not in (0, 1):
        raise ValueError(
            "El estado del ARECF debe ser 0 o 1"
        )

    if estado == 1:
        if codigo_motivo not in (1, 2, 3, 4):
            raise ValueError(
                "El código de motivo debe ser 1, 2, 3 o 4"
            )

    if estado == 0:
        codigo_motivo = None

    try:
        empresa_id = uuid.UUID(
            str(empresa_uuid)
        )

    except (ValueError, TypeError):
        raise ValueError(
            "El UUID de la empresa no es válido"
        )

    # --------------------------------------------------
    # OBTENER CERTIFICADO ACTIVO
    # --------------------------------------------------

    registro = await db.scalar(
        select(EcfCertificado)
        .where(
            EcfCertificado.empresa_uuid == empresa_id,
            EcfCertificado.estado == "activo"
        )
        .order_by(
            EcfCertificado.creado_en.desc()
        )
        .limit(1)
    )

    if not registro:
        raise RuntimeError(
            "La empresa no tiene un certificado electrónico activo"
        )

    # --------------------------------------------------
    # DESCIFRAR PKCS12
    # --------------------------------------------------

    certificado_bytes, cert_password = (
        _ecf_descifrar_certificado(registro)
    )

    private_key, cert, cadena = (
        load_key_and_certificates(
            certificado_bytes,
            cert_password.encode("utf-8")
        )
    )

    if not private_key or not cert:
        raise RuntimeError(
            "El PKCS#12 no contiene certificado y clave privada"
        )

    if not isinstance(
        private_key,
        rsa.RSAPrivateKey
    ):
        raise RuntimeError(
            "El certificado debe utilizar una clave RSA"
        )

    # --------------------------------------------------
    # VERIFICAR VIGENCIA
    # --------------------------------------------------

    ahora = datetime.now(timezone.utc)

    fecha_inicio = cert.not_valid_before_utc
    fecha_vencimiento = cert.not_valid_after_utc

    if ahora < fecha_inicio or ahora > fecha_vencimiento:
        raise RuntimeError(
            "El certificado no está vigente"
        )

    # --------------------------------------------------
    # VERIFICAR CLAVE PRIVADA
    # --------------------------------------------------

    clave_publica_privada = (
        private_key.public_key().public_bytes(
            Encoding.DER,
            PublicFormat.SubjectPublicKeyInfo
        )
    )

    clave_publica_certificado = (
        cert.public_key().public_bytes(
            Encoding.DER,
            PublicFormat.SubjectPublicKeyInfo
        )
    )

    if clave_publica_privada != clave_publica_certificado:
        raise RuntimeError(
            "La clave privada no corresponde al certificado"
        )

    # --------------------------------------------------
    # VERIFICAR HUELLA DIGITAL
    # --------------------------------------------------

    fingerprint = cert.fingerprint(
        hashes.SHA256()
    ).hex()

    if fingerprint.lower() != registro.fingerprint_sha256.lower():
        raise RuntimeError(
            "La huella digital del certificado no coincide"
        )

    # --------------------------------------------------
    # VERIFICAR NÚMERO DE SERIE
    # --------------------------------------------------

    serial = format(
        cert.serial_number,
        "x"
    )

    if serial.lower() != registro.serial_number.lower():
        raise RuntimeError(
            "El número de serie del certificado no coincide"
        )

    # --------------------------------------------------
    # VERIFICAR TITULAR Y EMISOR
    # --------------------------------------------------

    if cert.subject.rfc4514_string() != registro.subject_dn:
        raise RuntimeError(
            "El titular del certificado no coincide con el registro"
        )

    if cert.issuer.rfc4514_string() != registro.issuer_dn:
        raise RuntimeError(
            "El emisor del certificado no coincide con el registro"
        )

    # --------------------------------------------------
    # FECHA Y HORA DEL ACUSE
    # --------------------------------------------------

    zona_dgii = ZoneInfo(
        "America/Santo_Domingo"
    )

    fecha_acuse = datetime.now(
        zona_dgii
    ).strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    # --------------------------------------------------
    # CONSTRUIR XML ARECF
    # --------------------------------------------------

    root = _ecf_lxml.Element(
        "ARECF",
        nsmap={
            "xsi": "http://www.w3.org/2001/XMLSchema-instance",
            "xsd": "http://www.w3.org/2001/XMLSchema"
        }
    )

    detalle = _ecf_lxml.SubElement(
        root,
        "DetalleAcusedeRecibo"
    )

    _ecf_lxml.SubElement(
        detalle,
        "Version"
    ).text = "1.0"

    _ecf_lxml.SubElement(
        detalle,
        "RNCEmisor"
    ).text = str(rnc_emisor).strip()

    _ecf_lxml.SubElement(
        detalle,
        "RNCComprador"
    ).text = str(rnc_comprador).strip()

    _ecf_lxml.SubElement(
        detalle,
        "eNCF"
    ).text = str(encf).strip()

    _ecf_lxml.SubElement(
        detalle,
        "Estado"
    ).text = str(estado)

    if estado == 1:

        _ecf_lxml.SubElement(
            detalle,
            "CodigoMotivoNoRecibido"
        ).text = str(codigo_motivo)

    _ecf_lxml.SubElement(
        detalle,
        "FechaHoraAcuseRecibo"
    ).text = fecha_acuse

    # --------------------------------------------------
    # CREAR PLANTILLA XMLDSIG
    # --------------------------------------------------

    signature = _ecf_xmlsec.template.create(
        root,
        _ecf_xmlsec.Transform.C14N,
        _ecf_xmlsec.Transform.RSA_SHA256,
        ns="ds"
    )

    root.append(signature)

    referencia = _ecf_xmlsec.template.add_reference(
        signature,
        _ecf_xmlsec.Transform.SHA256,
        uri=""
    )

    _ecf_xmlsec.template.add_transform(
        referencia,
        _ecf_xmlsec.Transform.ENVELOPED
    )

    # --------------------------------------------------
    # AGREGAR CERTIFICADO X509
    # --------------------------------------------------

    key_info = _ecf_xmlsec.template.ensure_key_info(
        signature
    )

    x509_data = _ecf_xmlsec.template.add_x509_data(
        key_info
    )

    _ecf_xmlsec.template.x509_data_add_certificate(
        x509_data
    )

    # --------------------------------------------------
    # PREPARAR CLAVE PRIVADA
    # --------------------------------------------------

    private_key_pem = private_key.private_bytes(
        Encoding.PEM,
        PrivateFormat.PKCS8,
        NoEncryption()
    )

    cert_pem = cert.public_bytes(
        Encoding.PEM
    )

    signing_key = _ecf_xmlsec.Key.from_memory(
        private_key_pem,
        _ecf_xmlsec.KeyFormat.PEM,
        None
    )

    signing_key.load_cert_from_memory(
        cert_pem,
        _ecf_xmlsec.KeyFormat.CERT_PEM
    )

    # --------------------------------------------------
    # FIRMAR XML
    # --------------------------------------------------

    signing_context = _ecf_xmlsec.SignatureContext()

    signing_context.key = signing_key

    signing_context.sign(
        signature
    )

    # --------------------------------------------------
    # SERIALIZAR XML FIRMADO
    # --------------------------------------------------

    contenido_firmado = _ecf_lxml.tostring(
        root,
        encoding="UTF-8",
        xml_declaration=True
    )

    # --------------------------------------------------
    # VALIDAR XSD OFICIAL ARECF
    # --------------------------------------------------

    ruta_xsd = (
        Path(__file__).resolve().parent
        / "dgii"
        / "xsd"
        / "arecf"
        / "ARECF-v1.0.xsd"
    )

    if not ruta_xsd.is_file():
        raise RuntimeError(
            "No se encontró el XSD oficial ARECF-v1.0.xsd"
        )

    parser = _ecf_parser_seguro()

    try:

        documento_xsd = _ecf_lxml.parse(
            str(ruta_xsd),
            parser
        )

        esquema = _ecf_lxml.XMLSchema(
            documento_xsd
        )

        documento = _ecf_lxml.fromstring(
            contenido_firmado,
            parser
        )

        esquema.assertValid(
            documento
        )

    except _ecf_lxml.DocumentInvalid as exc:

        error = esquema.error_log.last_error

        raise RuntimeError(
            "El ARECF generado no cumple el XSD: "
            + (
                str(error)
                if error
                else str(exc)
            )
        ) from exc

    except _ecf_lxml.XMLSyntaxError as exc:

        raise RuntimeError(
            "No se pudo interpretar el ARECF generado"
        ) from exc

    except _ecf_lxml.XMLSchemaParseError as exc:

        raise RuntimeError(
            "El XSD ARECF no pudo compilarse: "
            + str(exc)
        ) from exc

    # --------------------------------------------------
    # VERIFICAR FIRMA GENERADA
    # --------------------------------------------------

    firma_generada = documento.xpath(
        "./ds:Signature",
        namespaces={
            "ds": _ECF_XMLDSIG_NS
        }
    )

    if len(firma_generada) != 1:
        raise RuntimeError(
            "No se encontró la firma digital del ARECF"
        )

    verify_key = _ecf_xmlsec.Key.from_memory(
        cert_pem,
        _ecf_xmlsec.KeyFormat.CERT_PEM,
        None
    )

    verify_context = _ecf_xmlsec.SignatureContext()

    verify_context.enabled_reference_uris = (
        _ecf_xmlsec.constants.TransformUriTypeEmpty
    )

    verify_context.key = verify_key

    try:

        verify_context.verify(
            firma_generada[0]
        )

    except Exception as exc:

        raise RuntimeError(
            "La firma digital del ARECF no pudo verificarse"
        ) from exc

    # --------------------------------------------------
    # RESULTADO
    # --------------------------------------------------

    return contenido_firmado

@app.post("/fe/recepcion/api/ecf")
async def recibir_ecf_factuplus(
    request: Request,
    xml: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
):
    _rate_limit(request, limiter_webhook)

    contenido = await xml.read(
        _ECF_MAX_XML_BYTES + 1
    )

    if not contenido:
        raise HTTPException(
            status_code=400,
            detail="El archivo XML está vacío"
        )

    if len(contenido) > _ECF_MAX_XML_BYTES:
        raise HTTPException(
            status_code=413,
            detail="El XML excede el tamaño máximo permitido"
        )

    if (
        b"<!DOCTYPE" in contenido.upper()
        or b"<!ENTITY" in contenido.upper()
    ):
        raise HTTPException(
            status_code=400,
            detail="No se permiten declaraciones DTD ni entidades XML"
        )

    try:
        xml_original = contenido.decode("utf-8-sig")

        root = _ecf_lxml.fromstring(
            contenido,
            parser=_ecf_parser_seguro()
        )

    except (UnicodeDecodeError, _ecf_lxml.XMLSyntaxError):
        raise HTTPException(
            status_code=400,
            detail="El archivo no contiene un XML UTF-8 válido"
        )

    if root.getroottree().docinfo.doctype:
        raise HTTPException(
            status_code=400,
            detail="No se permiten declaraciones DOCTYPE"
        )

    if _ecf_local_name(root.tag) != "ecf":
        raise HTTPException(
            status_code=400,
            detail="El XML recibido no tiene raíz ECF"
        )

    rnc_emisor = _ecf_normalizar_rnc(
        _ecf_xml_text(root, "RNCEmisor")
    )

    rnc_comprador = _ecf_normalizar_rnc(
        _ecf_xml_text(root, "RNCComprador")
    )

    encf = str(
        _ecf_xml_text(root, "eNCF") or ""
    ).strip().upper()

    tipo_xml = str(
        _ecf_xml_text(root, "TipoeCF") or ""
    ).strip().upper()

    tipo_ecf = (
        f"E{tipo_xml}"
        if tipo_xml.isdigit()
        else tipo_xml or encf[:3]
    )

    if len(rnc_emisor) not in (9, 11):
        raise HTTPException(
            status_code=400,
            detail="RNC/Cédula del emisor inválido o ausente"
        )

    if len(rnc_comprador) not in (9, 11):
        raise HTTPException(
            status_code=400,
            detail="RNC/Cédula del comprador inválido o ausente"
        )

    if tipo_ecf not in _ECF_TIPOS_PERMITIDOS:
        raise HTTPException(
            status_code=400,
            detail="Tipo de e-CF no reconocido"
        )

    if not _ecf_re.fullmatch(
        r"E(?:31|32|33|34|41|43|44|45|46|47)\d{10}",
        encf
    ):
        raise HTTPException(
            status_code=400,
            detail="El e-NCF no cumple la estructura esperada"
        )

    if encf[:3] != tipo_ecf:
        raise HTTPException(
            status_code=400,
            detail="El tipo de e-CF no coincide con el e-NCF"
        )

    try:
        empresa_result = await db.execute(
            select(Company).where(
                func.regexp_replace(
                    func.coalesce(Company.rnc, ""),
                    "[^0-9]",
                    "",
                    "g"
                ) == rnc_comprador
            )
        )

        empresa = empresa_result.scalars().first()

    except Exception:
        await db.rollback()
        logger.exception("Error identificando empresa receptora")

        raise HTTPException(
            status_code=503,
            detail="No se pudo identificar la empresa receptora"
        )

    if not empresa:
        raise HTTPException(
            status_code=404,
            detail="No existe una empresa asociada al RNC comprador"
        )

    empresa_uuid = str(empresa.uuid)

    xml_sha256 = hashlib.sha256(
        contenido
    ).hexdigest()

    lock_key = (
        f"{empresa_uuid}:{rnc_emisor}:{encf}"
    )

    factura_id = None
    acuse_id = None
    intento_id = None
    fuerza_motivo = None

    try:

        # Bloqueo persistente para evitar procesamientos simultáneos
        # del mismo emisor y e-NCF entre diferentes workers.

        await db.execute(
            text("""
                SELECT pg_advisory_xact_lock(
                    hashtextextended(:lock_key, 0)
                )
            """),
            {
                "lock_key": lock_key
            }
        )

        # Buscar comprobante existente.

        existente_result = await db.execute(
            select(EcfRecibido).where(
                EcfRecibido.empresa_uuid == empresa_uuid,
                EcfRecibido.rnc_emisor == rnc_emisor,
                EcfRecibido.encf == encf
            ).with_for_update()
        )

        existente = existente_result.scalar_one_or_none()

        if existente:

            factura_id = existente.id

            mismo_xml = (
                existente.xml_sha256 == xml_sha256
            )

            if mismo_xml:

                acuse_result = await db.execute(
                    select(EcfAcuse)
                    .where(
                        EcfAcuse.ecf_recibido_id == factura_id
                    )
                    .with_for_update()
                )

                acuse = acuse_result.scalar_one_or_none()

                if (
                    acuse
                    and acuse.xml_arecf_firmado
                    and acuse.estado == "enviado"
                ):

                    xml_anterior = acuse.xml_arecf_firmado

                    await db.commit()

                    return Response(
                        content=xml_anterior,
                        media_type="application/xml",
                        status_code=200
                    )

                if acuse:

                    acuse.estado = "pendiente_firmar"
                    acuse.error_detalle = None
                    acuse_id = acuse.id

                else:

                    nuevo_acuse = EcfAcuse(
                        ecf_recibido_id=factura_id,
                        estado="pendiente_firmar"
                    )

                    db.add(nuevo_acuse)

                    await db.flush()

                    acuse_id = nuevo_acuse.id

            else:

                # El mismo e-NCF llegó con contenido diferente.
                fuerza_motivo = 3

        else:

            nuevo_ecf = EcfRecibido(
                empresa_uuid=empresa_uuid,
                tipo_ecf=tipo_ecf,
                rnc_emisor=rnc_emisor,
                rnc_comprador=rnc_comprador,
                encf=encf,
                xml_original=xml_original,
                xml_sha256=xml_sha256,
                estado_procesamiento="pendiente_revision"
            )

            db.add(nuevo_ecf)

            await db.flush()

            factura_id = nuevo_ecf.id

            nuevo_acuse = EcfAcuse(
                ecf_recibido_id=factura_id,
                estado="pendiente_firmar"
            )

            db.add(nuevo_acuse)

            await db.flush()

            acuse_id = nuevo_acuse.id

        # Registrar intento de recepción.

        nuevo_intento = EcfRecepcionIntento(
            empresa_uuid=empresa_uuid,
            ecf_recibido_id=factura_id,
            rnc_emisor=rnc_emisor,
            rnc_comprador=rnc_comprador,
            encf=encf,
            xml_sha256=xml_sha256,
            xml_original=xml_original,
            estado="recibido",
            detalle=(
                "Duplicado con contenido diferente"
                if fuerza_motivo == 3
                else None
            )
        )

        db.add(nuevo_intento)

        await db.flush()

        intento_id = nuevo_intento.id

        # ======================================================
        # VALIDACIÓN Y CLASIFICACIÓN
        # ======================================================

        estado_arecf = 0
        motivo_arecf = None
        detalle_validacion = None

        if fuerza_motivo == 3:

            estado_arecf = 1
            motivo_arecf = 3

        else:

            # 1. Validar contra el XSD oficial.

            try:

                _ecf_validar_xsd_ecf(
                    contenido,
                    tipo_ecf
                )

            except ValueError as exc:

                estado_arecf = 1
                motivo_arecf = 1
                detalle_validacion = str(exc)

            except RuntimeError as exc:

                raise HTTPException(
                    status_code=503,
                    detail=str(exc)
                )

            # 2. Verificar firma digital si la estructura es válida.

            if estado_arecf == 0:

                try:

                    resultado_firma = (
                        _ecf_verificar_firma_xml(
                            contenido
                        )
                    )

                    if not resultado_firma.get(
                        "firma_criptografica_valida"
                    ):
                        raise ValueError(
                            "La firma digital del e-CF no es válida"
                        )

                    if not resultado_firma.get(
                        "cadena_certificacion_valida"
                    ):
                        raise ValueError(
                            "La cadena del certificado no es confiable"
                        )

                    if not resultado_firma.get(
                        "revocacion_verificada"
                    ):
                        raise RuntimeError(
                            "No se pudo verificar la revocación"
                        )

                    if (
                        resultado_firma.get("rnc_emisor")
                        != rnc_emisor
                    ):
                        raise ValueError(
                            "El RNC emisor no coincide con el XML firmado"
                        )

                    # La autorización del titular como delegado del
                    # emisor debe verificarse antes de aceptar el e-CF.

                    resultado_validacion_firma = resultado_firma

                except ValueError as exc:

                    estado_arecf = 1
                    motivo_arecf = 2
                    detalle_validacion = str(exc)

                except RuntimeError as exc:

                    raise HTTPException(
                        status_code=503,
                        detail=(
                            "No está disponible la validación de confianza "
                            "del certificado del emisor"
                        )
                    ) from exc

        # ======================================================
        # GENERAR Y FIRMAR ARECF EN EL SERVIDOR
        # ======================================================

        try:

            xml_arecf_firmado_bytes = (
                await _ecf_firmar_arecf_servidor(
                    db=db,
                    empresa_uuid=empresa_uuid,
                    rnc_emisor=rnc_emisor,
                    rnc_comprador=rnc_comprador,
                    encf=encf,
                    estado=estado_arecf,
                    codigo_motivo=motivo_arecf
                )
            )

            xml_arecf_firmado = (
                xml_arecf_firmado_bytes.decode("utf-8")
            )

        except Exception as exc:

            logger.exception(
                "Error firmando ARECF en servidor empresa=%s encf=%s",
                empresa_uuid,
                encf
            )

            if acuse_id:

                acuse = await db.get(
                    EcfAcuse,
                    acuse_id
                )

                if acuse:
                    acuse.estado = "pendiente_firmar"
                    acuse.error_detalle = str(exc)[:1000]

            intento = await db.get(
                EcfRecepcionIntento,
                intento_id
            )

            if intento:
                intento.estado = "error"
                intento.http_status = 503
                intento.detalle = str(exc)[:1000]

            await db.commit()

            raise HTTPException(
                status_code=503,
                detail=(
                    "No se pudo generar el ARECF. "
                    "El documento quedó registrado para reintento."
                )
            )

        # ======================================================
        # GUARDAR RESULTADO
        # ======================================================

        intento = await db.get(
            EcfRecepcionIntento,
            intento_id
        )

        if fuerza_motivo == 3:

            intento.estado = "duplicado"
            intento.http_status = 200
            intento.codigo_respuesta = estado_arecf
            intento.xml_arecf_firmado = xml_arecf_firmado
            intento.detalle = (
                "e-NCF duplicado con contenido diferente"
            )

        else:

            acuse = await db.get(
                EcfAcuse,
                acuse_id
            )

            factura = await db.get(
                EcfRecibido,
                factura_id
            )

            acuse.estado = "enviado"
            acuse.codigo_estado = estado_arecf
            acuse.codigo_motivo = motivo_arecf
            acuse.xml_arecf_firmado = xml_arecf_firmado
            acuse.fecha_generacion = func.now()
            acuse.fecha_envio = func.now()
            acuse.error_detalle = None

            factura.estado_procesamiento = (
                "recibido"
                if estado_arecf == 0
                else "rechazado"
            )

            intento.estado = "procesado"
            intento.http_status = 200
            intento.codigo_respuesta = estado_arecf
            intento.xml_arecf_firmado = xml_arecf_firmado

            intento.detalle = (
                "e-CF recibido"
                if estado_arecf == 0
                else (
                    f"e-CF no recibido; "
                    f"motivo {motivo_arecf}: "
                    f"{detalle_validacion or ''}"
                )
            )

        await db.commit()

        logger.info(
            "ECF RECEPCION PROCESADA empresa=%s emisor=%s encf=%s estado=%s motivo=%s",
            empresa_uuid,
            rnc_emisor,
            encf,
            estado_arecf,
            motivo_arecf
        )

        return Response(
            content=xml_arecf_firmado,
            media_type="application/xml",
            status_code=200
        )

    except HTTPException:
        await db.rollback()
        raise

    except IntegrityError:

        await db.rollback()

        logger.exception(
            "Conflicto de integridad en recepción ECF empresa=%s encf=%s",
            empresa_uuid,
            encf
        )

        raise HTTPException(
            status_code=409,
            detail="Conflicto al registrar el comprobante electrónico"
        )

    except Exception:

        await db.rollback()

        logger.exception(
            "Error procesando recepción ECF empresa=%s encf=%s",
            empresa_uuid,
            encf
        )

        raise HTTPException(
            status_code=500,
            detail="No se pudo completar la recepción del e-CF"
        )


async def obtener_siguiente_venta_detalle_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                venta_detalle_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT venta_detalle_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM venta_detalle
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET venta_detalle_cursor = :venta_detalle_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING venta_detalle_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "venta_detalle_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
     
async def obtener_siguiente_cajas_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                cajas_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT cajas_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM cajas
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET cajas_cursor = :cajas_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING cajas_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "cajas_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_productos_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                productos_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT productos_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM productos
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET productos_cursor = :productos_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING productos_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "productos_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_pagos_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                pagos_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT pagos_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM pagos
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET pagos_cursor = :pagos_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING pagos_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "pagos_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_ventas_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                ventas_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT ventas_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM ventas
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET ventas_cursor = :ventas_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING ventas_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "ventas_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )

async def obtener_siguiente_caja_movimientos_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                caja_movimientos_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT caja_movimientos_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM caja_movimientos
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET caja_movimientos_cursor = :caja_movimientos_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING caja_movimientos_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "caja_movimientos_cursor":
                siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )   
    
async def obtener_siguiente_cajas_config_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                cajas_config_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT cajas_config_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM cajas_config
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET cajas_config_cursor = :cajas_config_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING cajas_config_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "cajas_config_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    ) 
    
async def obtener_siguiente_roles_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                roles_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT roles_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM roles
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET roles_cursor = :roles_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING roles_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "roles_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )

async def obtener_siguiente_usuario_roles_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                usuario_roles_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT usuario_roles_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM usuario_roles
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET usuario_roles_cursor = :usuario_roles_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING usuario_roles_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "usuario_roles_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_rol_permisos_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                rol_permisos_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT rol_permisos_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM rol_permisos
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET rol_permisos_cursor = :rol_permisos_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING rol_permisos_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "rol_permisos_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_usuarios_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                usuarios_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT usuarios_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM usuarios
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET usuarios_cursor = :usuarios_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING usuarios_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "usuarios_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_metodos_pago_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                metodos_pago_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT metodos_pago_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM metodos_pago
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET metodos_pago_cursor = :metodos_pago_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING metodos_pago_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "metodos_pago_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_suplidores_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                suplidores_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT suplidores_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM suplidores
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET suplidores_cursor = :suplidores_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING suplidores_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "suplidores_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_compras_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                compras_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT compras_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM compras
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET compras_cursor = :compras_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING compras_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "compras_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_compra_detalles_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                compras_detalles_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {"empresa_uuid": empresa_uuid}
    )

    resultado = await db.execute(
        text("""
            SELECT compras_detalles_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {"empresa_uuid": empresa_uuid}
    )

    cursor_actual = int(resultado.scalar_one() or 0)

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(MAX(sync_cursor), 0)
            FROM compras_detalles
            WHERE empresa_uuid = :empresa_uuid
        """),
        {"empresa_uuid": empresa_uuid}
    )

    max_cursor = int(resultado_max.scalar_one() or 0)

    siguiente_cursor = max(cursor_actual, max_cursor) + 1

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET compras_detalles_cursor = :compras_detalles_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING compras_detalles_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "compras_detalles_cursor": siguiente_cursor
        }
    )

    return int(resultado_final.scalar_one())

async def obtener_siguiente_devoluciones_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                devoluciones_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT devoluciones_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM devoluciones
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET devoluciones_cursor = :devoluciones_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING devoluciones_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "devoluciones_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_devolucion_detalle_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                devolucion_detalle_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT devolucion_detalle_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM devolucion_detalle
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET devolucion_detalle_cursor = :devolucion_detalle_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING devolucion_detalle_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "devolucion_detalle_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_clientes_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                clientes_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT clientes_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM clientes
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET clientes_cursor = :clientes_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING clientes_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "clientes_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    

async def obtener_siguiente_cotizaciones_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                cotizaciones_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT cotizaciones_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM cotizaciones
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET cotizaciones_cursor = :cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING cotizaciones_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )


async def obtener_siguiente_cotizacion_detalles_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                cotizacion_detalles_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT cotizacion_detalles_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(cd.sync_cursor),
                0
            )
            FROM cotizacion_detalles AS cd
            INNER JOIN cotizaciones AS c
                ON c.id = cd.cotizacion_id
            WHERE c.empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET cotizacion_detalles_cursor = :cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING cotizacion_detalles_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_descuentos_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                descuentos_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT descuentos_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM descuentos
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = max(
        cursor_actual,
        max_cursor
    ) + 1

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET descuentos_cursor = :descuentos_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING descuentos_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "descuentos_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_descuento_productos_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                descuento_productos_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT descuento_productos_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM descuento_productos
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = max(
        cursor_actual,
        max_cursor
    ) + 1

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET descuento_productos_cursor = :descuento_productos_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING descuento_productos_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "descuento_productos_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_descuento_clientes_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                descuento_clientes_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT descuento_clientes_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM descuento_clientes
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = max(
        cursor_actual,
        max_cursor
    ) + 1

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET descuento_clientes_cursor = :descuento_clientes_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING descuento_clientes_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "descuento_clientes_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_descuento_condiciones_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                descuento_condiciones_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT descuento_condiciones_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM descuento_condiciones
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = max(
        cursor_actual,
        max_cursor
    ) + 1

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET descuento_condiciones_cursor = :descuento_condiciones_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING descuento_condiciones_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "descuento_condiciones_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
async def obtener_siguiente_descuento_dias_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                descuento_dias_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT descuento_dias_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM descuento_dias
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = max(
        cursor_actual,
        max_cursor
    ) + 1

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET descuento_dias_cursor = :descuento_dias_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING descuento_dias_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "descuento_dias_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
    
async def obtener_siguiente_auditorias_inventario_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                auditorias_inventario_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT auditorias_inventario_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM auditorias_inventario
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET auditorias_inventario_cursor = :cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING auditorias_inventario_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )
    
    

async def obtener_siguiente_auditorias_inventario_detalles_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                auditorias_inventario_detalles_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT auditorias_inventario_detalles_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM auditorias_inventario_detalles
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET auditorias_inventario_detalles_cursor = :cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING auditorias_inventario_detalles_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )  


async def obtener_siguiente_abonos_clientes_cursor(
    db: AsyncSession,
    empresa_uuid: str
):
    await db.execute(
        text("""
            INSERT INTO empresa_sync_counters (
                empresa_uuid,
                abonos_clientes_cursor
            )
            VALUES (
                :empresa_uuid,
                0
            )
            ON CONFLICT (empresa_uuid)
            DO NOTHING
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    resultado = await db.execute(
        text("""
            SELECT abonos_clientes_cursor
            FROM empresa_sync_counters
            WHERE empresa_uuid = :empresa_uuid
            FOR UPDATE
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    cursor_actual = int(
        resultado.scalar_one() or 0
    )

    resultado_max = await db.execute(
        text("""
            SELECT COALESCE(
                MAX(sync_cursor),
                0
            )
            FROM abonos_clientes
            WHERE empresa_uuid = :empresa_uuid
        """),
        {
            "empresa_uuid": empresa_uuid
        }
    )

    max_cursor = int(
        resultado_max.scalar_one() or 0
    )

    siguiente_cursor = (
        max(cursor_actual, max_cursor) + 1
    )

    resultado_final = await db.execute(
        text("""
            UPDATE empresa_sync_counters
            SET abonos_clientes_cursor = :abonos_clientes_cursor
            WHERE empresa_uuid = :empresa_uuid
            RETURNING abonos_clientes_cursor
        """),
        {
            "empresa_uuid": empresa_uuid,
            "abonos_clientes_cursor": siguiente_cursor
        }
    )

    return int(
        resultado_final.scalar_one()
    )

""" PAGINA WEB """

class LoginRequest(BaseModel):
    correo: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


@app.post("/auth/login")
async def auth_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db)
):
    _rate_limit(request, limiter_sensitive)

    correo = payload.correo.strip().lower()

    result = await db.execute(
        select(User).where(
            func.lower(User.correo) == correo,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuarios = result.scalars().all()

    if not usuarios:
        raise HTTPException(
            status_code=401,
            detail="Correo o contraseña incorrectos"
        )

    if len(usuarios) > 1:
        raise HTTPException(
            status_code=409,
            detail="Este correo está asociado a varias cuentas"
        )

    user = usuarios[0]

    if not pwd_context.verify(
        payload.password,
        user.password_hash
    ):
        raise HTTPException(
            status_code=401,
            detail="Correo o contraseña incorrectos"
        )

    refresh_token = secrets.token_urlsafe(48)
    web_session = WebSession(
        user_id=user.id,
        refresh_token_hash=sha256_hex(refresh_token),
        last_activity_at=datetime.now(timezone.utc),
    )
    db.add(web_session)
    await db.flush()

    set_web_access_cookie(response, issue_web_access_token(user, web_session.id))
    set_web_refresh_cookie(response, refresh_token)
    await db.commit()

    return {
        "ok": True,
        "mensaje": "Inicio de sesión exitoso",
        "access_expires_in": WEB_ACCESS_MINUTES * 60,
        "usuario": {
            "id": str(user.id),
            "empresa_uuid": user.empresa_uuid,
            "nombre": user.nombre,
            "correo": user.correo,
            "usuario": user.usuario,
            "activo": user.activo,
            "permitir_nube": user.permitir_nube
        }
    }


@app.post("/auth/refresh")
async def auth_refresh(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    """Rotate a browser refresh token and issue a new 15-minute access JWT."""
    refresh_token = request.cookies.get(web_refresh_cookie_name())
    if not refresh_token:
        raise HTTPException(status_code=401, detail="No hay una sesión renovable")

    token_hash = sha256_hex(refresh_token)
    # Serialize rotations for this token.  A token already in the previous slot
    # is a replay, so revoke the complete session rather than accepting it.
    result = await db.execute(
        select(WebSession).where(WebSession.refresh_token_hash == token_hash).with_for_update()
    )
    session = result.scalar_one_or_none()
    if not session:
        replay = await db.execute(
            select(WebSession).where(WebSession.previous_refresh_token_hash == token_hash).with_for_update()
        )
        replay_session = replay.scalar_one_or_none()
        if replay_session and replay_session.revoked_at is None:
            replay_session.revoked_at = datetime.now(timezone.utc)
            await db.commit()
        failed = JSONResponse(status_code=401, content={"detail": "Refresh token inválido o reutilizado"})
        clear_web_auth_cookies(failed)
        return failed

    now = datetime.now(timezone.utc)
    if session.revoked_at is not None or session.last_activity_at <= now - WEB_IDLE_TIMEOUT:
        if session.revoked_at is None:
            session.revoked_at = now
            await db.commit()
        failed = JSONResponse(status_code=401, content={"detail": "Sesión expirada por inactividad"})
        clear_web_auth_cookies(failed)
        return failed

    user = await db.get(User, session.user_id)
    if not user or not user.activo or user.deleted_at is not None:
        session.revoked_at = now
        await db.commit()
        failed = JSONResponse(status_code=401, content={"detail": "Usuario no válido"})
        clear_web_auth_cookies(failed)
        return failed

    new_refresh_token = secrets.token_urlsafe(48)
    session.previous_refresh_token_hash = session.refresh_token_hash
    session.refresh_token_hash = sha256_hex(new_refresh_token)
    session.last_activity_at = now
    await db.commit()

    set_web_access_cookie(response, issue_web_access_token(user, session.id))
    set_web_refresh_cookie(response, new_refresh_token)
    return {"ok": True, "access_expires_in": WEB_ACCESS_MINUTES * 60}


@app.post("/auth/logout")
async def auth_logout(request: Request, response: Response, db: AsyncSession = Depends(get_db)):
    refresh_token = request.cookies.get(web_refresh_cookie_name())
    if refresh_token:
        token_hash = sha256_hex(refresh_token)
        result = await db.execute(
            update(WebSession)
            .where(
                (WebSession.refresh_token_hash == token_hash)
                | (WebSession.previous_refresh_token_hash == token_hash),
                WebSession.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(timezone.utc))
        )
        if result.rowcount:
            await db.commit()
    clear_web_auth_cookies(response)
    return {"ok": True}

class PushSubscriptionKeysRequest(BaseModel):
    p256dh: str = Field(min_length=1, max_length=255)
    auth: str = Field(min_length=1, max_length=255)


class PushSubscriptionRequest(BaseModel):
    endpoint: str = Field(min_length=10, max_length=2048)
    keys: PushSubscriptionKeysRequest
    dispositivo: str | None = Field(default=None, max_length=255)


async def obtener_usuario_web_autenticado(
    request: Request,
    db: AsyncSession,
) -> User:
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)
    if not token:
        raise HTTPException(status_code=401, detail="No hay una sesión activa")

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if payload.get("typ") != "access":
            raise HTTPException(status_code=401, detail="Token inválido")
        usuario_uuid = uuid.UUID(payload.get("user_id"))
    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada",
        )

    result = await db.execute(
        select(User).where(
            User.id == usuario_uuid,
            User.activo.is_(True),
            User.deleted_at.is_(None),
        )
    )
    usuario = result.scalar_one_or_none()
    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada",
        )
    return usuario


@app.get("/push/vapid-public-key")
async def obtener_clave_publica_push():
    if not VAPID_PUBLIC_KEY or not VAPID_PRIVATE_KEY:
        raise HTTPException(
            status_code=503,
            detail="Las notificaciones Push no están configuradas",
        )
    return {"public_key": VAPID_PUBLIC_KEY}


@app.post("/push/subscriptions")
async def registrar_suscripcion_push(
    payload: PushSubscriptionRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    if not VAPID_PUBLIC_KEY or not VAPID_PRIVATE_KEY:
        raise HTTPException(
            status_code=503,
            detail="Las notificaciones Push no están configuradas",
        )

    endpoint_parseado = urlparse(payload.endpoint)
    if (
        endpoint_parseado.scheme != "https"
        or not endpoint_parseado.netloc
        or endpoint_parseado.username
        or endpoint_parseado.password
    ):
        raise HTTPException(
            status_code=422,
            detail="El endpoint Push debe ser una URL HTTPS válida",
        )

    usuario = await obtener_usuario_web_autenticado(request, db)
    ahora = datetime.now(timezone.utc)
    sentencia = insert(PushSubscription).values(
        empresa_uuid=usuario.empresa_uuid,
        usuario_uuid=usuario.id,
        endpoint=payload.endpoint,
        p256dh=payload.keys.p256dh,
        auth=payload.keys.auth,
        activo=True,
        dispositivo=payload.dispositivo,
        fecha_creacion=ahora,
        fecha_actualizacion=ahora,
    )
    sentencia = sentencia.on_conflict_do_update(
        constraint="uq_push_subscriptions_endpoint",
        set_={
            "empresa_uuid": usuario.empresa_uuid,
            "usuario_uuid": usuario.id,
            "p256dh": payload.keys.p256dh,
            "auth": payload.keys.auth,
            "activo": True,
            "dispositivo": payload.dispositivo,
            "fecha_actualizacion": ahora,
        },
    ).returning(PushSubscription.id)

    suscripcion_id = (await db.execute(sentencia)).scalar_one()
    await db.commit()
    return {"ok": True, "id": str(suscripcion_id), "activo": True}


@app.get("/push/subscriptions/status")
async def consultar_estado_suscripcion_push(
    request: Request,
    endpoint: str = Query(..., min_length=10, max_length=2048),
    db: AsyncSession = Depends(get_db),
):
    usuario = await obtener_usuario_web_autenticado(request, db)
    result = await db.execute(
        select(PushSubscription.activo).where(
            PushSubscription.endpoint == endpoint,
            PushSubscription.usuario_uuid == usuario.id,
            PushSubscription.empresa_uuid == usuario.empresa_uuid,
        )
    )
    activo = result.scalar_one_or_none()
    return {"ok": True, "activo": bool(activo)}


@app.delete("/push/subscriptions/current")
async def desactivar_suscripcion_push(
    request: Request,
    endpoint: str = Query(..., min_length=10, max_length=2048),
    db: AsyncSession = Depends(get_db),
):
    usuario = await obtener_usuario_web_autenticado(request, db)
    result = await db.execute(
        update(PushSubscription)
        .where(
            PushSubscription.endpoint == endpoint,
            PushSubscription.usuario_uuid == usuario.id,
            PushSubscription.empresa_uuid == usuario.empresa_uuid,
        )
        .values(
            activo=False,
            fecha_actualizacion=datetime.now(timezone.utc),
        )
    )
    await db.commit()
    return {"ok": True, "activo": False, "actualizada": bool(result.rowcount)}


async def contar_notificaciones_push_pendientes(
    db: AsyncSession,
    usuario: User,
) -> int:
    cantidad = await db.scalar(
        select(func.count(PushNotification.id)).where(
            PushNotification.empresa_uuid == usuario.empresa_uuid,
            PushNotification.usuario_uuid == usuario.id,
            PushNotification.leida_en.is_(None),
        )
    )
    return int(cantidad or 0)


@app.get("/push/notifications/unread-count")
async def obtener_conteo_notificaciones_push(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    usuario = await obtener_usuario_web_autenticado(request, db)
    pendientes = await contar_notificaciones_push_pendientes(db, usuario)
    return {"ok": True, "pendientes": pendientes}


@app.get("/push/notifications/pending")
async def obtener_notificaciones_push_pendientes(
    request: Request,
    limite: int = Query(50, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
):
    usuario = await obtener_usuario_web_autenticado(request, db)
    pendientes = await contar_notificaciones_push_pendientes(db, usuario)
    resultado = await db.execute(
        select(PushNotification)
        .where(
            PushNotification.empresa_uuid == usuario.empresa_uuid,
            PushNotification.usuario_uuid == usuario.id,
            PushNotification.leida_en.is_(None),
        )
        .order_by(
            PushNotification.fecha_creacion.desc(),
            PushNotification.id.desc(),
        )
        .limit(limite)
    )

    return {
        "ok": True,
        "pendientes": pendientes,
        "notificaciones": [
            {
                "id": str(notificacion.id),
                "titulo": notificacion.titulo,
                "cuerpo": notificacion.cuerpo,
                "url": notificacion.url,
                "fecha_creacion": notificacion.fecha_creacion.isoformat(),
            }
            for notificacion in resultado.scalars().all()
        ],
    }


@app.post("/push/notifications/{notification_id}/read")
async def marcar_notificacion_push_leida(
    notification_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    usuario = await obtener_usuario_web_autenticado(request, db)
    await db.execute(
        update(PushNotification)
        .where(
            PushNotification.id == notification_id,
            PushNotification.empresa_uuid == usuario.empresa_uuid,
            PushNotification.usuario_uuid == usuario.id,
            PushNotification.leida_en.is_(None),
        )
        .values(leida_en=datetime.now(timezone.utc))
    )
    await db.commit()
    pendientes = await contar_notificaciones_push_pendientes(db, usuario)
    return {"ok": True, "pendientes": pendientes}


@app.post("/push/notifications/read-all")
async def marcar_todas_notificaciones_push_leidas(
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    usuario = await obtener_usuario_web_autenticado(request, db)
    await db.execute(
        update(PushNotification)
        .where(
            PushNotification.empresa_uuid == usuario.empresa_uuid,
            PushNotification.usuario_uuid == usuario.id,
            PushNotification.leida_en.is_(None),
        )
        .values(leida_en=datetime.now(timezone.utc))
    )
    await db.commit()
    pendientes = await contar_notificaciones_push_pendientes(db, usuario)
    return {"ok": True, "pendientes": pendientes}


@app.get("/auth/me")
async def auth_me(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"

    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="No hay una sesión activa"
        )

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if payload.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = payload.get("user_id")

        if not user_id:
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        usuario_uuid = uuid.UUID(user_id)

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    result = await db.execute(
        select(User).where(
            User.id == usuario_uuid,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = result.scalar_one_or_none()

    if not usuario:
        raise HTTPException(
            status_code=401,
            detail="El usuario no existe o está desactivado"
        )

    return {
        "ok": True,
        "usuario": {
            "id": str(usuario.id),
            "empresa_uuid": usuario.empresa_uuid,
            "nombre": usuario.nombre,
            "correo": usuario.correo,
            "usuario": usuario.usuario,
            "activo": usuario.activo,
            "permitir_nube": usuario.permitir_nube
        }
    }
    
    
async def enviar_evento_empresa(empresa_uuid, evento):
    await enviar_evento(
        str(empresa_uuid),
        evento
    )
    
@app.get("/empresa/mi-empresa")
async def obtener_mi_empresa(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="No hay una sesión activa"
        )

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if payload.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = payload.get("user_id")

        if not user_id:
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        usuario_uuid = uuid.UUID(user_id)

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == usuario_uuid,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario:
        raise HTTPException(
            status_code=401,
            detail="Usuario no válido"
        )

    if not usuario.empresa_uuid:
        raise HTTPException(
            status_code=404,
            detail="El usuario no tiene una empresa asignada"
        )

    resultado_empresa = await db.execute(
        select(Company).where(
            Company.uuid == usuario.empresa_uuid,
            Company.deleted_at.is_(None)
        )
    )

    empresa = resultado_empresa.scalar_one_or_none()
    resultado_metodos = await db.execute(
        select(MetodoPago).where(
            MetodoPago.empresa_uuid == usuario.empresa_uuid,
            MetodoPago.activo.is_(True)
        )
    )

    metodos_pago = resultado_metodos.scalars().all()

    if not empresa:
        raise HTTPException(
            status_code=404,
            detail="No se encontró la empresa"
        )

    return {
        "ok": True,
        "empresa": {
            "id": empresa.id,
            "uuid": empresa.uuid,
            "nombre": empresa.nombre,
            "telefono": empresa.telefono,
            "rnc": empresa.rnc,
            "direccion": empresa.direccion,
            "ncf": empresa.ncf,
            "uso_balanza": empresa.uso_balanza,
            "facturas_electronicas": empresa.facturas_electronicas,
            "created_at": empresa.created_at.isoformat() if empresa.created_at else None,
            "updated_at": empresa.updated_at.isoformat() if empresa.updated_at else None,
            
            "metodos_pago": [
            {
                "id": metodo.id,
                "nombre": metodo.nombre
            }
            for metodo in metodos_pago
        ]
        }
    }
    

@app.get("/productos/{producto_id}")
async def obtener_producto_por_id(
    producto_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    usuario = await obtener_usuario_web_autenticado(request, db)
    result = await db.execute(
        select(Producto, UnidadMedida)
        .join(
            UnidadMedida,
            and_(
                Producto.unidad_id == UnidadMedida.id,
                UnidadMedida.empresa_uuid == usuario.empresa_uuid,
                UnidadMedida.deleted_at.is_(None),
            ),
        )
        .where(
            Producto.id == producto_id,
            Producto.empresa_uuid == usuario.empresa_uuid,
            Producto.activo.is_(True),
            Producto.deleted_at.is_(None),
        )
    )
    fila = result.first()
    if not fila:
        raise HTTPException(status_code=404, detail="Producto no encontrado")

    producto, unidad = fila
    return {
        "ok": True,
        "producto": {
            "id": str(producto.id),
            "codigo_barras": producto.codigo_barras,
            "codigo_balanza": producto.codigo_balanza,
            "codigo_interno": producto.codigo_interno,
            "es_balanza": producto.es_balanza,
            "nombre": producto.nombre,
            "precio": float(producto.precio or 0),
            "costo": float(producto.costo or 0),
            "margen": float(producto.margen or 0),
            "stock": float(producto.stock or 0),
            "stock_minimo": float(producto.stock_minimo or 0),
            "itbis": float(producto.itbis or 0),
            "unidad_id": str(producto.unidad_id),
            "unidad_nombre": unidad.nombre,
            "plural": unidad.plural,
            "unidad_plural": unidad.plural,
            "permitir_decimal": unidad.permitir_decimal,
            "activo": producto.activo,
            "version": producto.version,
            "sync_cursor": producto.sync_cursor,
            "created_at": (
                producto.created_at.isoformat()
                if producto.created_at
                else None
            ),
            "updated_at": (
                producto.updated_at.isoformat()
                if producto.updated_at
                else None
            ),
        },
    }


@app.get("/productos")
async def obtener_productos(
    request: Request,
    db: AsyncSession = Depends(get_db),
    pagina: int = Query(1, ge=1),
    por_pagina: int = Query(25, ge=1, le=100),
    busqueda: str | None = None,
    stock: str = "Todos",
    itbis: str = "Todos",
    ordenar: str = "reciente",
    unidad_id: UUID | None = None
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(status_code=401, detail="Sesión no activa")

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if payload.get("typ") != "access":
            raise HTTPException(status_code=401, detail="Token inválido")

        user_id = UUID(payload.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Sesión inválida o expirada")

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada"
        )

    filtros = [
        Producto.empresa_uuid == usuario.empresa_uuid,
        Producto.activo.is_(True),
        Producto.deleted_at.is_(None),
        UnidadMedida.empresa_uuid == usuario.empresa_uuid,
        UnidadMedida.deleted_at.is_(None)
    ]

    if busqueda and busqueda.strip():
        termino = f"%{busqueda.strip()}%"

        filtros.append(
            or_(
                Producto.nombre.ilike(termino),
                Producto.codigo_barras.ilike(termino),
                Producto.codigo_interno.ilike(termino),
                Producto.codigo_balanza.ilike(termino)
            )
        )

    if stock == "Disponible":
        filtros.append(Producto.stock > Producto.stock_minimo)

    elif stock == "Stock bajo":
        filtros.extend([
            Producto.stock > 0,
            Producto.stock <= Producto.stock_minimo
        ])

    elif stock == "Sin stock":
        filtros.append(Producto.stock <= 0)

    if itbis in ("18", "16", "0"):
        filtros.append(Producto.itbis == Decimal(itbis))

    elif itbis == "Otros":
        filtros.append(~Producto.itbis.in_([
            Decimal("0"),
            Decimal("16"),
            Decimal("18")
        ]))

    if unidad_id:
        filtros.append(Producto.unidad_id == unidad_id)

    consulta_base = (
        select(Producto, UnidadMedida)
        .join(
            UnidadMedida,
            Producto.unidad_id == UnidadMedida.id
        )
        .where(*filtros)
    )

    total = await db.scalar(
        select(func.count())
        .select_from(consulta_base.subquery())
    )

    ordenamientos = {
        "reciente": Producto.created_at.desc(),
        "nombre": Producto.nombre.asc(),
        "precio-asc": Producto.precio.asc(),
        "precio-desc": Producto.precio.desc(),
        "stock-asc": Producto.stock.asc(),
        "stock-desc": Producto.stock.desc()
    }

    consulta = consulta_base.order_by(
        ordenamientos.get(ordenar, Producto.created_at.desc())
    )

    resultado = await db.execute(
        consulta
        .offset((pagina - 1) * por_pagina)
        .limit(por_pagina)
    )

    filas = resultado.all()

    return {
        "ok": True,
        "productos": [
            {
                "id": str(p.id),
                "codigo_barras": p.codigo_barras,
                "codigo_balanza": p.codigo_balanza,
                "codigo_interno": p.codigo_interno,
                "es_balanza": p.es_balanza,
                "nombre": p.nombre,
                "precio": float(p.precio),
                "costo": float(p.costo),
                "margen": float(p.margen),
                "stock": float(p.stock),
                "stock_minimo": float(p.stock_minimo),
                "itbis": float(p.itbis),
                "unidad_id": str(p.unidad_id),
                "unidad_nombre": u.nombre,
                "unidad_plural": u.plural,
                "permitir_decimal": u.permitir_decimal,
                "activo": p.activo,
                "version": p.version,
                "sync_cursor": p.sync_cursor,
                "created_at": p.created_at.isoformat() if p.created_at else None,
                "updated_at": p.updated_at.isoformat() if p.updated_at else None
            }
            for p, u in filas
        ],
        "paginacion": {
            "pagina": pagina,
            "por_pagina": por_pagina,
            "total": total or 0,
            "total_paginas": (
                (total + por_pagina - 1) // por_pagina
                if total else 0
            )
        }
    }

@app.get("/unidades-medida")
async def obtener_unidades(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(status_code=401, detail="Sesión no activa")

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if payload.get("typ") != "access":
            raise HTTPException(status_code=401, detail="Token inválido")

        user_id = UUID(payload.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Sesión inválida")

    resultado = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(status_code=403, detail="Empresa no asignada")

    resultado = await db.execute(
        select(UnidadMedida)
        .where(
            UnidadMedida.empresa_uuid == usuario.empresa_uuid,
            UnidadMedida.deleted_at.is_(None)
        )
        .order_by(UnidadMedida.nombre.asc())
    )

    unidades = resultado.scalars().all()

    return {
        "ok": True,
        "unidades": [
            {
                "id": str(u.id),
                "nombre": u.nombre,
                "plural": u.plural,
                "permitir_decimal": u.permitir_decimal
            }
            for u in unidades
        ]
    }
    

class EntradaStockRequest(BaseModel):
    cantidad: Decimal
    motivo: str = Field(min_length=1, max_length=250)
    movimiento_id: uuid.UUID



@app.post("/productos/{producto_id}/stock/entrada")
async def registrar_entrada_stock(
    producto_id: uuid.UUID,
    payload: EntradaStockRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(status_code=401, detail="Sesión no activa")

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(status_code=401, detail="Token inválido")

        user_id = uuid.UUID(token_data.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Sesión inválida o expirada")

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(status_code=403, detail="Usuario sin empresa asignada")

    cantidad = Decimal(str(payload.cantidad))

    if not cantidad.is_finite() or cantidad <= 0:
        raise HTTPException(
            status_code=400,
            detail="La cantidad debe ser mayor que cero"
        )

    if not payload.motivo.strip():
        raise HTTPException(status_code=400, detail="Debes indicar el motivo")

    try:
        
        resultado_producto = await db.execute(
            select(Producto, UnidadMedida)
            .join(
                UnidadMedida,
                and_(
                    Producto.unidad_id == UnidadMedida.id,
                    UnidadMedida.empresa_uuid == usuario.empresa_uuid,
                    UnidadMedida.deleted_at.is_(None)
                )
            )
            .where(
                Producto.id == producto_id,
                Producto.empresa_uuid == usuario.empresa_uuid,
                Producto.activo.is_(True),
                Producto.deleted_at.is_(None)
            )
            .with_for_update(of=Producto)
        )

        fila = resultado_producto.first()

        if not fila:
            raise HTTPException(status_code=404, detail="Producto no encontrado")

        producto, unidad = fila

        if not unidad.permitir_decimal and cantidad != cantidad.to_integral_value():
            raise HTTPException(
                status_code=400,
                detail="La unidad de este producto no permite cantidades decimales"
            )


        resultado_existente = await db.execute(
            select(HistorialStock).where(
                HistorialStock.movimiento_id == payload.movimiento_id,
                HistorialStock.empresa_uuid == usuario.empresa_uuid
            )
        )

        historial_existente = resultado_existente.scalar_one_or_none()

        if historial_existente:
            await db.rollback()

            return {
                "ok": True,
                "duplicado": True,
                "movimiento_id": str(payload.movimiento_id),
                "sync_cursor": historial_existente.sync_cursor
            }

        resultado_cursor = await db.execute(
            text("""
                INSERT INTO empresa_sync_counters (
                    empresa_uuid,
                    historial_stock_cursor
                )
                VALUES (
                    :empresa_uuid,
                    1
                )
                ON CONFLICT (empresa_uuid)
                DO UPDATE SET
                    historial_stock_cursor =
                        empresa_sync_counters.historial_stock_cursor + 1
                RETURNING historial_stock_cursor
            """),
            {"empresa_uuid": usuario.empresa_uuid}
        )

        sync_cursor = resultado_cursor.scalar_one()

        stock_antes = Decimal(str(producto.stock or 0))
        stock_despues = stock_antes + cantidad

        producto.stock = stock_despues
        operacion_id = uuid.uuid4()
        historial = HistorialStock(
            movimiento_id=payload.movimiento_id,
            operacion_id=operacion_id,
            empresa_uuid=usuario.empresa_uuid,
            producto_id=producto.id,
            tipo_movimiento="entrada",
            cantidad=cantidad,
            stock_antes=stock_antes,
            stock_despues=stock_despues,
            referencia=payload.motivo.strip(),
            usuario_id=usuario.id,
            sync_cursor=sync_cursor
        )

        db.add(historial)

        await db.flush()
        
        evento = {
            "tipo": "producto_actualizado",
            "accion": "stock_actualizado",

            "movimiento_id": str(payload.movimiento_id),
            "operacion_id": str(operacion_id),

            "empresa_uuid": str(producto.empresa_uuid),
            "producto_id": str(producto.id),

            "cantidad": float(cantidad),
            "tipo_movimiento": "entrada",

            "stock_antes": float(stock_antes),
            "stock_despues": float(stock_despues),

            "referencia": payload.motivo.strip(),

            "usuario_id": str(usuario.id),

            "codigo_barras": producto.codigo_barras,
            "codigo_balanza": producto.codigo_balanza,
            "codigo_interno": producto.codigo_interno,

            "es_balanza": producto.es_balanza,
            "nombre": producto.nombre,

            "precio": float(producto.precio or 0),
            "costo": float(producto.costo or 0),

            "stock": float(stock_despues),
            "stock_minimo": float(producto.stock_minimo or 0),

            "itbis": float(producto.itbis or 0),

            "unidad_id": (
                str(producto.unidad_id)
                if producto.unidad_id
                else None
            ),

            "activo": producto.activo,
            "sync_status": producto.sync_status,

            "deleted_at": (
                producto.deleted_at.isoformat()
                if producto.deleted_at
                else None
            ),

            "version": producto.version,

            "updated_at": (
                producto.updated_at.isoformat()
                if producto.updated_at
                else None
            ),

            "created_at": (
                producto.created_at.isoformat()
                if producto.created_at
                else None
            ),

            "sync_cursor": sync_cursor
        }

        await db.commit()

        if VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY:
            background_tasks.add_task(
                enviar_notificacion_entrada_stock,
                str(usuario.empresa_uuid),
                str(producto.id),
                producto.nombre,
                str(cantidad),
                str(payload.movimiento_id),
            )
            logger.info(
                "Push de entrada de stock programado: empresa=%s, "
                "producto=%s, movimiento=%s",
                usuario.empresa_uuid,
                producto.id,
                payload.movimiento_id,
            )
        else:
            logger.warning(
                "Notificación Push omitida para movimiento %s: "
                "las claves VAPID no están configuradas",
                payload.movimiento_id,
            )

        try:
            await enviar_evento_empresa(
                str(usuario.empresa_uuid),
                evento
            )
        except Exception:
            logger.exception(
                "ERROR ENVIANDO EVENTO WEBSOCKET DE ENTRADA DE STOCK"
            )

        return {
            "ok": True,
            "duplicado": False,
            "movimiento_id": str(payload.movimiento_id),
            "operacion_id": str(operacion_id),
            "producto_id": str(producto.id),
            "cantidad": float(cantidad),
            "stock_antes": float(stock_antes),
            "stock_despues": float(stock_despues),
            "sync_cursor": sync_cursor
        }

        return {
            "ok": True,
            "duplicado": False,
            "movimiento_id": str(payload.movimiento_id),
            "producto_id": str(producto.id),
            "cantidad": float(cantidad),
            "stock_antes": float(stock_antes),
            "stock_despues": float(stock_despues),
            "sync_cursor": sync_cursor
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception:
        await db.rollback()
        logger.exception("ERROR REGISTRANDO ENTRADA DE STOCK")
        raise HTTPException(
            status_code=500,
            detail="No se pudo registrar la entrada de inventario"
        )

class ProductoCrearItem(BaseModel):
    nombre: str
    es_balanza: bool = False
    codigo_barra: Optional[str] = None
    codigo_balanza: Optional[str] = None
    codigo_interno: Optional[str] = None
    precio: Decimal = Decimal("0")
    costo: Decimal = Decimal("0")
    margen: Decimal = Decimal("0")
    stock: Decimal = Decimal("0")
    stock_alerta: Decimal = Decimal("0")
    itbis: Decimal = Decimal("0")
    unidad_id: UUID
    
class CrearProductosRequest(BaseModel):
    productos: list[ProductoCrearItem]

@app.post("/productos")
async def registrar_productos(
    payload: CrearProductosRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(status_code=401, detail="Sesión no activa")

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(status_code=401, detail="Token inválido")

        user_id = uuid.UUID(token_data.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada"
        )

    if not payload.productos:
        raise HTTPException(
            status_code=400,
            detail="Debes agregar al menos un producto"
        )

    eventos = []
    productos_registrados = []

    try:
        for item in payload.productos:

            nombre = item.nombre.strip()

            if not nombre:
                raise HTTPException(
                    status_code=400,
                    detail="El nombre del producto es obligatorio"
                )

            precio = Decimal(str(item.precio))
            costo = Decimal(str(item.costo))
            margen = Decimal(str(item.margen))
            stock = Decimal(str(item.stock))
            stock_minimo = Decimal(str(item.stock_alerta))
            itbis = Decimal(str(item.itbis))

            valores = [
                precio,
                costo,
                margen,
                stock,
                stock_minimo,
                itbis
            ]

            if any(not valor.is_finite() for valor in valores):
                raise HTTPException(
                    status_code=400,
                    detail=f"Valores numéricos inválidos para {nombre}"
                )

            if precio < 0 or costo < 0 or stock < 0 or stock_minimo < 0:
                raise HTTPException(
                    status_code=400,
                    detail=f"Los valores no pueden ser negativos para {nombre}"
                )

            resultado_unidad = await db.execute(
                select(UnidadMedida).where(
                    UnidadMedida.id == item.unidad_id,
                    UnidadMedida.empresa_uuid == usuario.empresa_uuid,
                    UnidadMedida.deleted_at.is_(None)
                )
            )

            unidad = resultado_unidad.scalar_one_or_none()

            if not unidad:
                raise HTTPException(
                    status_code=400,
                    detail=f"La unidad de medida de {nombre} no es válida"
                )

            if not unidad.permitir_decimal and stock != stock.to_integral_value():
                raise HTTPException(
                    status_code=400,
                    detail=f"La unidad de {nombre} no permite cantidades decimales"
                )

            producto_id = uuid.uuid4()

            sync_cursor = await obtener_siguiente_productos_cursor(
                db,
                usuario.empresa_uuid
            )
            
            resultado_codigo = await db.execute(
                select(Producto.codigo_interno)
                .where(
                    Producto.empresa_uuid == usuario.empresa_uuid,
                    Producto.codigo_interno.op("~")(r"^[0-9]+$")
                )
                .order_by(
                    cast(Producto.codigo_interno, BigInteger).desc()
                )
                .limit(1)
            )

            ultimo_codigo = resultado_codigo.scalar_one_or_none()

            codigo_interno = str(
                int(ultimo_codigo) + 1 if ultimo_codigo else 1
            )
            
            ahora = datetime.now(timezone.utc)

            producto = Producto(
                id=producto_id,
                empresa_uuid=usuario.empresa_uuid,

                sync_cursor=sync_cursor,

                codigo_barras=(
                    item.codigo_barra.strip()
                    if item.codigo_barra
                    else None
                ),

                codigo_balanza=(
                    item.codigo_balanza.strip()
                    if item.codigo_balanza
                    else None
                ),

                codigo_interno=codigo_interno,

                es_balanza=item.es_balanza,
                nombre=nombre,

                precio=precio,
                costo=costo,
                margen=margen,

                stock=stock,
                stock_minimo=stock_minimo,

                itbis=itbis,
                unidad_id=unidad.id,

                activo=True,
                version=1,
                sync_status="synced",

                created_at=ahora,
                updated_at=ahora,
                deleted_at=None
            )
            
            db.add(producto)

            await db.flush()

            evento = {
                "tipo": "producto_actualizado",
                "accion": "crear",

                "empresa_uuid": str(usuario.empresa_uuid),
                "producto_id": str(producto.id),

                "codigo_barras": producto.codigo_barras,
                "codigo_balanza": producto.codigo_balanza,
                "codigo_interno": producto.codigo_interno,

                "es_balanza": producto.es_balanza,
                "nombre": producto.nombre,

                "precio": float(producto.precio or 0),
                "costo": float(producto.costo or 0),
                "margen": float(producto.margen or 0),

                "stock": float(producto.stock or 0),
                "stock_minimo": float(producto.stock_minimo or 0),

                "itbis": float(producto.itbis or 0),

                "unidad_id": str(producto.unidad_id),

                "activo": producto.activo,
                "sync_status": producto.sync_status,
                "version": producto.version,

                "deleted_at": None,

                "updated_at": (
                    producto.updated_at.isoformat()
                    if producto.updated_at
                    else None
                ),

                "created_at": (
                    producto.created_at.isoformat()
                    if producto.created_at
                    else None
                ),

                "sync_cursor": sync_cursor
            }

            eventos.append(evento)

            productos_registrados.append({
                "id": str(producto.id),
                "nombre": producto.nombre,
                "stock": float(producto.stock or 0),
                "sync_cursor": sync_cursor
            })

        await db.commit()

        for evento in eventos:
            try:
                await enviar_evento_empresa(
                    str(usuario.empresa_uuid),
                    evento
                )
            except Exception:
                logger.exception(
                    "ERROR ENVIANDO EVENTO WEBSOCKET DE CREACIÓN DE PRODUCTO"
                )

        return {
            "ok": True,
            "total": len(productos_registrados),
            "productos": productos_registrados
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception:
        await db.rollback()

        logger.exception("ERROR REGISTRANDO PRODUCTOS")

        raise HTTPException(
            status_code=500,
            detail="No se pudieron registrar los productos"
        )

class ReducirStockRequest(BaseModel):
    cantidad: Decimal
    motivo: str = Field(min_length=1, max_length=250)
    movimiento_id: uuid.UUID
    

@app.post("/productos/{producto_id}/stock/salida")
async def registrar_salida_stock(
    producto_id: uuid.UUID,
    payload: ReducirStockRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Sesión no activa"
        )

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = uuid.UUID(token_data.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada"
        )

    cantidad = Decimal(str(payload.cantidad))

    if not cantidad.is_finite() or cantidad <= 0:
        raise HTTPException(
            status_code=400,
            detail="La cantidad debe ser mayor que cero"
        )

    if not payload.motivo.strip():
        raise HTTPException(
            status_code=400,
            detail="Debes indicar el motivo"
        )

    try:
        resultado_producto = await db.execute(
            select(Producto, UnidadMedida)
            .join(
                UnidadMedida,
                and_(
                    Producto.unidad_id == UnidadMedida.id,
                    UnidadMedida.empresa_uuid == usuario.empresa_uuid,
                    UnidadMedida.deleted_at.is_(None)
                )
            )
            .where(
                Producto.id == producto_id,
                Producto.empresa_uuid == usuario.empresa_uuid,
                Producto.activo.is_(True),
                Producto.deleted_at.is_(None)
            )
            .with_for_update(of=Producto)
        )

        fila = resultado_producto.first()

        if not fila:
            raise HTTPException(
                status_code=404,
                detail="Producto no encontrado"
            )

        producto, unidad = fila

        if (
            not unidad.permitir_decimal
            and cantidad != cantidad.to_integral_value()
        ):
            raise HTTPException(
                status_code=400,
                detail="La unidad de este producto no permite cantidades decimales"
            )

        resultado_existente = await db.execute(
            select(HistorialStock).where(
                HistorialStock.movimiento_id == payload.movimiento_id,
                HistorialStock.empresa_uuid == usuario.empresa_uuid
            )
        )

        historial_existente = resultado_existente.scalar_one_or_none()

        if historial_existente:
            if historial_existente.sync_cursor is None:
                raise ValueError(
                    "El movimiento ya existe, pero no tiene sync_cursor asignado"
                )

            await db.rollback()

            return {
                "ok": True,
                "duplicado": True,
                "movimiento_id": str(payload.movimiento_id),
                "sync_cursor": historial_existente.sync_cursor
            }

        stock_antes = Decimal(str(producto.stock or 0))

        if stock_antes < cantidad:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Stock insuficiente. "
                    f"Stock actual: {stock_antes}, "
                    f"cantidad a reducir: {cantidad}"
                )
            )

        resultado_cursor = await db.execute(
            text("""
                INSERT INTO empresa_sync_counters (
                    empresa_uuid,
                    historial_stock_cursor
                )
                VALUES (
                    :empresa_uuid,
                    1
                )
                ON CONFLICT (empresa_uuid)
                DO UPDATE SET
                    historial_stock_cursor =
                        empresa_sync_counters.historial_stock_cursor + 1
                RETURNING historial_stock_cursor
            """),
            {
                "empresa_uuid": usuario.empresa_uuid
            }
        )

        sync_cursor = resultado_cursor.scalar_one()

        stock_despues = stock_antes - cantidad

        producto.stock = stock_despues
        alerta_stock = _registrar_alerta_stock(
            db,
            producto,
            stock_antes,
            stock_despues,
            movimiento_id=payload.movimiento_id,
        )

        operacion_id = uuid.uuid4()

        historial = HistorialStock(
            movimiento_id=payload.movimiento_id,
            operacion_id=operacion_id,
            empresa_uuid=usuario.empresa_uuid,
            producto_id=producto.id,
            tipo_movimiento="salida",
            cantidad=-cantidad,
            stock_antes=stock_antes,
            stock_despues=stock_despues,
            referencia=payload.motivo.strip(),
            usuario_id=usuario.id,
            sync_cursor=sync_cursor
        )

        db.add(historial)

        await db.flush()

        evento = {
            "tipo": "producto_actualizado",
            "accion": "stock_actualizado",

            "movimiento_id": str(payload.movimiento_id),
            "operacion_id": str(operacion_id),

            "empresa_uuid": str(producto.empresa_uuid),
            "producto_id": str(producto.id),

            "cantidad": float(-cantidad),
            "tipo_movimiento": "salida",

            "stock_antes": float(stock_antes),
            "stock_despues": float(stock_despues),

            "referencia": payload.motivo.strip(),

            "usuario_id": str(usuario.id),

            "codigo_barras": producto.codigo_barras,
            "codigo_balanza": producto.codigo_balanza,
            "codigo_interno": producto.codigo_interno,

            "es_balanza": producto.es_balanza,
            "nombre": producto.nombre,

            "precio": float(producto.precio or 0),
            "costo": float(producto.costo or 0),

            "stock": float(stock_despues),
            "stock_minimo": float(producto.stock_minimo or 0),

            "itbis": float(producto.itbis or 0),

            "unidad_id": (
                str(producto.unidad_id)
                if producto.unidad_id
                else None
            ),

            "activo": producto.activo,
            "sync_status": producto.sync_status,

            "deleted_at": (
                producto.deleted_at.isoformat()
                if producto.deleted_at
                else None
            ),

            "version": producto.version,

            "updated_at": (
                producto.updated_at.isoformat()
                if producto.updated_at
                else None
            ),

            "created_at": (
                producto.created_at.isoformat()
                if producto.created_at
                else None
            ),

            "sync_cursor": sync_cursor
        }

        await db.commit()

        if alerta_stock:
            await _notificar_alerta_stock(alerta_stock, background_tasks)

        try:
            await enviar_evento_empresa(
                str(usuario.empresa_uuid),
                evento
            )
        except Exception:
            logger.exception(
                "ERROR ENVIANDO EVENTO WEBSOCKET DE SALIDA DE STOCK"
            )

        return {
            "ok": True,
            "duplicado": False,
            "movimiento_id": str(payload.movimiento_id),
            "operacion_id": str(operacion_id),
            "producto_id": str(producto.id),
            "cantidad": float(cantidad),
            "stock_antes": float(stock_antes),
            "stock_despues": float(stock_despues),
            "sync_cursor": sync_cursor
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception:
        await db.rollback()

        logger.exception("ERROR REGISTRANDO SALIDA DE STOCK")

        raise HTTPException(
            status_code=500,
            detail="No se pudo registrar la salida de inventario"
        )


@app.get("/productos/{producto_id}/historial-stock")
async def obtener_historial_stock(
    producto_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Sesión no activa"
        )

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = uuid.UUID(token_data.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario_actual = resultado_usuario.scalar_one_or_none()

    if not usuario_actual or not usuario_actual.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada"
        )

    resultado_producto = await db.execute(
        select(Producto).where(
            Producto.id == producto_id,
            Producto.empresa_uuid == usuario_actual.empresa_uuid,
            Producto.deleted_at.is_(None)
        )
    )

    producto = resultado_producto.scalar_one_or_none()

    if not producto:
        raise HTTPException(
            status_code=404,
            detail="Producto no encontrado"
        )

    query = (
        select(
            HistorialStock,
            User.usuario,
            User.nombre
        )
        .outerjoin(
            User,
            User.id == HistorialStock.usuario_id
        )
        .where(
            HistorialStock.producto_id == producto_id,
            HistorialStock.empresa_uuid == usuario_actual.empresa_uuid
        )
        .order_by(
            HistorialStock.created_at.desc()
        )
    )

    resultado = await db.execute(query)

    filas = resultado.all()

    historial = []

    for h, usuario, nombre in filas:
        historial.append({
            "id": str(h.id),
            "movimiento_id": str(h.movimiento_id),
            "operacion_id": (
                str(h.operacion_id)
                if h.operacion_id else None
            ),
            "producto_id": str(h.producto_id),
            "tipo_movimiento": h.tipo_movimiento,
            "cantidad": float(h.cantidad or 0),
            "stock_antes": float(h.stock_antes or 0),
            "stock_despues": float(h.stock_despues or 0),
            "referencia": h.referencia,
            "usuario_id": (
                str(h.usuario_id)
                if h.usuario_id else None
            ),
            "usuario": usuario,
            "nombre": nombre,
            "created_at": (
                h.created_at.isoformat()
                if h.created_at else None
            )
        })

    return {
        "ok": True,
        "producto_id": str(producto_id),
        "total": len(historial),
        "data": historial
    }
    
class UnidadMedidaCrearItem(BaseModel):
    nombre: str
    plural: str
    permitir_decimal: bool = False


class CrearUnidadesMedidaRequest(BaseModel):
    unidades: list[UnidadMedidaCrearItem]


@app.post("/unidades-medida")
async def registrar_unidades_medida(
    payload: CrearUnidadesMedidaRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Sesión no activa"
        )

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = uuid.UUID(token_data.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada"
        )

    if not payload.unidades:
        raise HTTPException(
            status_code=400,
            detail="Debes agregar al menos una unidad de medida"
        )

    eventos = []
    unidades_registradas = []
    nombres_procesados = set()

    try:
        for item in payload.unidades:

            nombre = item.nombre.strip()
            plural = item.plural.strip()

            if not nombre or not plural:
                raise HTTPException(
                    status_code=400,
                    detail="El nombre y plural de la unidad son obligatorios"
                )

            nombre_normalizado = nombre.casefold()

            if nombre_normalizado in nombres_procesados:
                raise HTTPException(
                    status_code=400,
                    detail=f"La unidad {nombre} está repetida en la solicitud"
                )

            nombres_procesados.add(nombre_normalizado)

            resultado_unidad = await db.execute(
                select(UnidadMedida).where(
                    UnidadMedida.empresa_uuid == usuario.empresa_uuid,
                    func.lower(UnidadMedida.nombre) == nombre.lower(),
                    UnidadMedida.deleted_at.is_(None)
                )
            )

            unidad_existente = resultado_unidad.scalar_one_or_none()

            if unidad_existente:
                raise HTTPException(
                    status_code=400,
                    detail=f"La unidad {nombre} ya está registrada"
                )

            unidad_id = uuid.uuid4()
            ahora = datetime.now(timezone.utc)

            unidad = UnidadMedida(
                id=unidad_id,
                empresa_uuid=usuario.empresa_uuid,
                nombre=nombre,
                plural=plural,
                permitir_decimal=item.permitir_decimal,
                version=1,
                sync_status="synced",
                created_at=ahora,
                updated_at=ahora,
                deleted_at=None
            )

            db.add(unidad)

            await db.flush()

            evento = {
                "tipo": "unidad_medida_actualizada",
                "accion": "crear",

                "empresa_uuid": str(usuario.empresa_uuid),
                "unidad_id": str(unidad.id),

                "nombre": unidad.nombre,
                "plural": unidad.plural,
                "permitir_decimal": unidad.permitir_decimal,

                "version": unidad.version,
                "sync_status": unidad.sync_status,

                "deleted_at": None,

                "updated_at": unidad.updated_at.isoformat(),
                "created_at": unidad.created_at.isoformat()
            }

            eventos.append(evento)

            unidades_registradas.append({
                "id": str(unidad.id),
                "nombre": unidad.nombre,
                "plural": unidad.plural,
                "permitir_decimal": unidad.permitir_decimal
            })

        await db.commit()

        for evento in eventos:
            try:
                await enviar_evento_empresa(
                    str(usuario.empresa_uuid),
                    evento
                )
            except Exception:
                logger.exception(
                    "ERROR ENVIANDO EVENTO WEBSOCKET DE CREACIÓN DE UNIDAD"
                )

        return {
            "ok": True,
            "total": len(unidades_registradas),
            "unidades": unidades_registradas
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception:
        await db.rollback()

        logger.exception("ERROR REGISTRANDO UNIDADES DE MEDIDA")

        raise HTTPException(
            status_code=500,
            detail="No se pudieron registrar las unidades de medida"
        )




class ActualizarProductoRequest(BaseModel):
    nombre: Optional[str] = None
    codigo_barras: Optional[str] = None
    codigo_balanza: Optional[str] = None
    codigo_interno: Optional[str] = None
    es_balanza: Optional[bool] = None
    precio: Optional[Decimal] = None
    costo: Optional[Decimal] = None
    stock: Optional[Decimal] = None
    stock_minimo: Optional[Decimal] = None
    itbis: Optional[Decimal] = None
    activo: Optional[bool] = None
    unidad_id: Optional[UUID] = None



@app.put("/productos/{producto_id}")
async def actualizar_producto(
    producto_id: uuid.UUID,
    payload: ActualizarProductoRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Sesión no activa"
        )

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = uuid.UUID(token_data.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada"
        )

    try:

        resultado_producto = await db.execute(
            select(Producto).where(
                Producto.id == producto_id,
                Producto.empresa_uuid == usuario.empresa_uuid,
                Producto.deleted_at.is_(None)
            )
        )

        producto = resultado_producto.scalar_one_or_none()

        if not producto:
            raise HTTPException(
                status_code=404,
                detail="Producto no encontrado"
            )

        datos = payload.model_dump(
            exclude_unset=True
        )

        # Validar nombre
        if "nombre" in datos:
            datos["nombre"] = datos["nombre"].strip()

            if not datos["nombre"]:
                raise HTTPException(
                    status_code=400,
                    detail="El nombre del producto es obligatorio"
                )

        # Validar unidad de medida
        if datos.get("unidad_id"):

            resultado_unidad = await db.execute(
                select(UnidadMedida).where(
                    UnidadMedida.id == datos["unidad_id"],
                    UnidadMedida.empresa_uuid == usuario.empresa_uuid,
                    UnidadMedida.deleted_at.is_(None)
                )
            )

            unidad = resultado_unidad.scalar_one_or_none()

            if not unidad:
                raise HTTPException(
                    status_code=400,
                    detail="Unidad de medida no válida"
                )

        campos_permitidos = {
            "nombre",
            "codigo_barras",
            "codigo_balanza",
            "codigo_interno",
            "es_balanza",
            "precio",
            "costo",
            "stock",
            "stock_minimo",
            "itbis",
            "activo",
            "unidad_id"
        }

        for campo, valor in datos.items():

            if campo in campos_permitidos:
                setattr(producto, campo, valor)

        ahora = datetime.now(timezone.utc)

        sync_cursor = await obtener_siguiente_productos_cursor(
            db,
            usuario.empresa_uuid
        )

        producto.version = (producto.version or 0) + 1
        producto.sync_cursor = sync_cursor
        producto.sync_status = "synced"
        producto.updated_at = ahora

        
        evento = {
            "tipo": "producto_actualizado",
            "accion": "actualizado",

            "empresa_uuid": str(producto.empresa_uuid),
            "producto_id": str(producto.id),

            "codigo_barras": producto.codigo_barras,
            "codigo_balanza": producto.codigo_balanza,
            "codigo_interno": producto.codigo_interno,

            "es_balanza": producto.es_balanza,
            "nombre": producto.nombre,

            "precio": float(producto.precio or 0),
            "costo": float(producto.costo or 0),

            "stock": float(producto.stock or 0),
            "stock_minimo": float(producto.stock_minimo or 0),

            "itbis": float(producto.itbis or 0),

            "unidad_id": (
                str(producto.unidad_id)
                if producto.unidad_id
                else None
            ),

            "activo": producto.activo,

            "sync_status": producto.sync_status,

            "deleted_at": (
                producto.deleted_at.isoformat()
                if producto.deleted_at
                else None
            ),

            "version": producto.version,

            "sync_cursor": producto.sync_cursor,

            "updated_at": (
                producto.updated_at.isoformat()
                if producto.updated_at
                else None
            ),

            "created_at": (
                producto.created_at.isoformat()
                if producto.created_at
                else None
            )
        }


        await db.commit()

        await db.refresh(producto)

        try:
            await enviar_evento_empresa(
                str(usuario.empresa_uuid),
                evento
            )
        except Exception:
            logger.exception(
                "ERROR ENVIANDO EVENTO WEBSOCKET DE ACTUALIZACIÓN DE PRODUCTO"
            )

        return {
            "ok": True,
            "message": "Producto actualizado correctamente",
            "producto": {
                "id": str(producto.id),
                "nombre": producto.nombre,
                "codigo_barras": producto.codigo_barras,
                "codigo_balanza": producto.codigo_balanza,
                "codigo_interno": producto.codigo_interno,
                "es_balanza": producto.es_balanza,
                "precio": producto.precio,
                "costo": producto.costo,
                "stock": producto.stock,
                "stock_minimo": producto.stock_minimo,
                "itbis": producto.itbis,
                "activo": producto.activo,
                "unidad_id": str(producto.unidad_id) if producto.unidad_id else None,
                "version": producto.version,
                "sync_cursor": producto.sync_cursor,
                "updated_at": producto.updated_at.isoformat()
            }
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception:
        await db.rollback()

        logger.exception("ERROR ACTUALIZANDO PRODUCTO")

        raise HTTPException(
            status_code=500,
            detail="No se pudo actualizar el producto"
        )


class EliminarProductoRequest(BaseModel):
    contraseña: Optional[str] = None



@app.delete("/productos/{producto_id}")
async def eliminar_producto(
    producto_id: uuid.UUID,
    payload: EliminarProductoRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
    token = request.cookies.get(cookie_name)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Sesión no activa"
        )

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = uuid.UUID(token_data.get("user_id"))

    except (JWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    resultado_usuario = await db.execute(
        select(User).where(
            User.id == user_id,
            User.activo.is_(True),
            User.deleted_at.is_(None)
        )
    )

    usuario = resultado_usuario.scalar_one_or_none()

    if not usuario or not usuario.empresa_uuid:
        raise HTTPException(
            status_code=403,
            detail="Usuario sin empresa asignada"
        )

    try:

        # Validar contraseña del usuario
        if payload.contraseña and payload.contraseña.strip():

            if not verify_password(
                payload.contraseña,
                usuario.password
            ):
                raise HTTPException(
                    status_code=401,
                    detail="Contraseña incorrecta"
                )

        resultado_producto = await db.execute(
            select(Producto).where(
                Producto.id == producto_id,
                Producto.empresa_uuid == usuario.empresa_uuid
            ).with_for_update()
        )

        producto = resultado_producto.scalar_one_or_none()

        if not producto:
            raise HTTPException(
                status_code=404,
                detail="Producto no encontrado"
            )

        if producto.deleted_at is not None:
            await db.rollback()

            return {
                "ok": True,
                "duplicado": True,
                "message": "El producto ya estaba eliminado"
            }

        ahora = datetime.now(timezone.utc)

        siguiente_cursor = await obtener_siguiente_productos_cursor(
            db,
            usuario.empresa_uuid
        )

        producto.deleted_at = ahora
        producto.activo = False
        producto.sync_status = "synced"
        producto.version = (producto.version or 0) + 1
        producto.sync_cursor = siguiente_cursor
        producto.updated_at = ahora

        evento = {
            "tipo": "producto_actualizado",
            "accion": "eliminar_producto",

            "empresa_uuid": str(producto.empresa_uuid),
            "producto_id": str(producto.id),

            "codigo_barras": producto.codigo_barras,
            "codigo_balanza": producto.codigo_balanza,
            "codigo_interno": producto.codigo_interno,

            "es_balanza": producto.es_balanza,
            "nombre": producto.nombre,

            "precio": float(producto.precio or 0),
            "costo": float(producto.costo or 0),
            "stock": float(producto.stock or 0),
            "stock_minimo": float(producto.stock_minimo or 0),
            "itbis": float(producto.itbis or 0),

            "unidad_id": (
                str(producto.unidad_id)
                if producto.unidad_id else None
            ),

            "activo": producto.activo,
            "sync_status": producto.sync_status,
            "deleted_at": ahora.isoformat(),

            "version": producto.version,
            "sync_cursor": producto.sync_cursor,

            "updated_at": ahora.isoformat(),

            "created_at": (
                producto.created_at.isoformat()
                if producto.created_at else None
            )
        }

        await db.commit()

        try:
            await enviar_evento_empresa(
                str(usuario.empresa_uuid),
                evento
            )
        except Exception:
            logger.exception(
                "ERROR ENVIANDO EVENTO WEBSOCKET DE ELIMINACIÓN"
            )

        return {
            "ok": True,
            "message": "Producto eliminado correctamente",
            "producto_id": str(producto.id),
            "version": producto.version,
            "sync_cursor": producto.sync_cursor
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception:
        await db.rollback()

        logger.exception("ERROR ELIMINANDO PRODUCTO")

        raise HTTPException(
            status_code=500,
            detail="No se pudo eliminar el producto"
        )
        
""" VENTAS WEB """



@app.get("/ventas")
async def listar_ventas(
    request: Request,
    pagina: int = Query(1, ge=1),
    por_pagina: int = Query(10, ge=1, le=100),
    busqueda: str = "",
    estado: str = "Todos",
    tipo_pago: str = "Todos",
    fecha_desde: datetime | None = None,
    fecha_hasta: datetime | None = None,
    solo_resumen: bool = False,
    resumen_inicio: datetime | None = None,
    resumen_fin: datetime | None = None,
    resumen_inicio_anterior: datetime | None = None,
    resumen_fin_anterior: datetime | None = None,
    db: AsyncSession = Depends(get_db)
):
    try:
        cookie_name = "__Host-fp_access" if IS_PROD else "fp_access"
        token = request.cookies.get(cookie_name)

        if not token:
            raise HTTPException(status_code=401, detail="Sesión no válida")

        try:
            payload = jwt.decode(
                token,
                JWT_SECRET,
                algorithms=[JWT_ALGORITHM]
            )
        except JWTError:
            raise HTTPException(status_code=401, detail="Token inválido o expirado")

        if payload.get("typ") != "access":
            raise HTTPException(status_code=401, detail="Token no autorizado")

        user_id = payload.get("user_id")

        if not user_id:
            raise HTTPException(status_code=401, detail="Usuario no identificado")

        usuario_actual = await db.scalar(
            select(User).where(
                User.id == user_id,
                User.activo.is_(True)
            )
        )

        if not usuario_actual or not usuario_actual.empresa_uuid:
            raise HTTPException(status_code=401, detail="Usuario no autorizado")

        empresa_uuid = usuario_actual.empresa_uuid

        filtros = [
            Venta.empresa_uuid == empresa_uuid
        ]

        if fecha_desde is not None:
            filtros.append(Venta.fecha >= fecha_desde)

        if fecha_hasta is not None:
            filtros.append(Venta.fecha <= fecha_hasta)

        if estado and estado.lower() != "todos":
            filtros.append(
                func.lower(Venta.estado) == estado.lower()
            )

        if tipo_pago and tipo_pago.lower() != "todos":
            filtros.append(
                func.lower(Venta.tipo_pago) == tipo_pago.lower()
            )

        if busqueda.strip():
            termino = f"%{busqueda.strip()}%"

            filtros.append(
                or_(
                    cast(Venta.id, String).ilike(termino),
                    Cliente.nombre.ilike(termino),
                    Venta.tipo_pago.ilike(termino)
                )
            )

        if solo_resumen:
            if (
                resumen_inicio is None
                or resumen_fin is None
                or resumen_inicio_anterior is None
                or resumen_fin_anterior is None
            ):
                raise HTTPException(
                    status_code=422,
                    detail="Se requieren los rangos actual y anterior para el resumen"
                )

            rango_actual = and_(
                Venta.fecha >= resumen_inicio,
                Venta.fecha <= resumen_fin
            )
            rango_anterior = and_(
                Venta.fecha >= resumen_inicio_anterior,
                Venta.fecha <= resumen_fin_anterior
            )

            resultado_resumen = await db.execute(
                select(
                    func.coalesce(
                        func.sum(case((rango_actual, 1), else_=0)),
                        0
                    ).label("total"),
                    func.coalesce(
                        func.sum(case((rango_anterior, 1), else_=0)),
                        0
                    ).label("total_anterior"),
                    func.coalesce(
                        func.sum(case((rango_actual, Venta.total), else_=0)),
                        0
                    ).label("facturado"),
                    func.coalesce(
                        func.sum(case((rango_anterior, Venta.total), else_=0)),
                        0
                    ).label("facturado_anterior"),
                    func.coalesce(
                        func.sum(case((rango_actual, Venta.monto_pagado), else_=0)),
                        0
                    ).label("pagado"),
                    func.coalesce(
                        func.sum(case((rango_anterior, Venta.monto_pagado), else_=0)),
                        0
                    ).label("pagado_anterior"),
                    func.coalesce(
                        func.sum(case((rango_actual, Venta.monto_pendiente), else_=0)),
                        0
                    ).label("pendiente"),
                    func.coalesce(
                        func.sum(case((rango_anterior, Venta.monto_pendiente), else_=0)),
                        0
                    ).label("pendiente_anterior")
                )
                .select_from(Venta)
                .outerjoin(Cliente, Cliente.id == Venta.cliente_id)
                .where(*filtros)
            )
            resumen = resultado_resumen.one()

            return {
                "ok": True,
                "resumen": {
                    "total": int(resumen.total or 0),
                    "total_anterior": int(resumen.total_anterior or 0),
                    "facturado": float(resumen.facturado or 0),
                    "facturado_anterior": float(resumen.facturado_anterior or 0),
                    "pagado": float(resumen.pagado or 0),
                    "pagado_anterior": float(resumen.pagado_anterior or 0),
                    "pendiente": float(resumen.pendiente or 0),
                    "pendiente_anterior": float(resumen.pendiente_anterior or 0)
                }
            }

        total = await db.scalar(
            select(func.count(Venta.id))
            .select_from(Venta)
            .outerjoin(
                Cliente,
                Cliente.id == Venta.cliente_id
            )
            .where(*filtros)
        )

        total = total or 0

        total_paginas = max(
            1,
            (total + por_pagina - 1) // por_pagina
        )

        pagina = min(pagina, total_paginas)

        resultado = await db.execute(
            select(
                Venta,
                Cliente.nombre.label("cliente_nombre"),
                CajaConfig.nombre.label("caja_nombre"),
                User.nombre.label("atendido_por_nombre")
            )
            .outerjoin(
                Cliente,
                Cliente.id == Venta.cliente_id
            )
            .outerjoin(
                CajaConfig,
                CajaConfig.id == Venta.caja_id
            )
            .outerjoin(
                User,
                User.id == Venta.atendido_por
            )
            .where(*filtros)
            .order_by(
                Venta.fecha.desc(),
                Venta.id.desc()
            )
            .offset((pagina - 1) * por_pagina)
            .limit(por_pagina)
        )

        filas = resultado.all()

        if not filas:
            return {
                "ok": True,
                "ventas": [],
                "paginacion": {
                    "pagina": pagina,
                    "por_pagina": por_pagina,
                    "total": total,
                    "total_paginas": total_paginas
                }
            }

        ventas_base = []

        for venta, cliente_nombre, caja_nombre, atendido_por_nombre in filas:
            ventas_base.append({
                "venta": venta,
                "cliente_nombre": cliente_nombre or "Consumidor Final",
                "caja_nombre": caja_nombre or "Caja no identificada",
                "atendido_por_nombre": atendido_por_nombre or "Usuario no identificado"
            })

        venta_ids = [
            fila["venta"].id
            for fila in ventas_base
        ]

        # =========================
        # PRODUCTOS DE LAS VENTAS
        # =========================

        resultado_detalles = await db.execute(
            select(
                VentaDetalle,
                Producto.nombre.label("producto_nombre"),
                Producto.es_balanza,
                Producto.codigo_interno,
                UnidadMedida.nombre.label("unidad_nombre"),
                UnidadMedida.permitir_decimal
            )
            .outerjoin(
                Producto,
                and_(
                    Producto.id == VentaDetalle.producto_id,
                    Producto.empresa_uuid == empresa_uuid
                )
            )
            .outerjoin(
                UnidadMedida,
                and_(
                    UnidadMedida.id == Producto.unidad_id,
                    UnidadMedida.empresa_uuid == empresa_uuid
                )
            )
            .where(
                VentaDetalle.empresa_uuid == empresa_uuid,
                VentaDetalle.venta_id.in_(venta_ids)
            )
            .order_by(VentaDetalle.id)
        )

        detalles = resultado_detalles.all()

        detalle_ids = [
            detalle.id
            for detalle, *_ in detalles
        ]

        # =========================
        # DEVOLUCIONES COMPLETADAS
        # =========================

        resultado_devoluciones = await db.execute(
            select(Devolucion)
            .where(
                Devolucion.empresa_uuid == empresa_uuid,
                Devolucion.venta_id.in_(venta_ids),
                Devolucion.estado == "completada"
            )
            .order_by(Devolucion.fecha.desc())
        )

        devoluciones = resultado_devoluciones.scalars().all()

        devolucion_ids = [
            devolucion.id
            for devolucion in devoluciones
        ]

        resultado_devolucion_detalles = await db.execute(
            select(DevolucionDetalle)
            .where(
                DevolucionDetalle.empresa_uuid == empresa_uuid,
                DevolucionDetalle.devolucion_id.in_(devolucion_ids)
            )
            .order_by(DevolucionDetalle.id)
        ) if devolucion_ids else None

        devolucion_detalles = (
            resultado_devolucion_detalles.scalars().all()
            if resultado_devolucion_detalles
            else []
        )

        # =========================
        # PAGOS
        # =========================

        resultado_pagos = await db.execute(
            select(
                Pago,
                MetodoPago.nombre.label("metodo_pago_nombre")
            )
            .outerjoin(
                MetodoPago,
                and_(
                    MetodoPago.id == Pago.metodo_pago_id,
                    MetodoPago.empresa_uuid == empresa_uuid
                )
            )
            .where(
                Pago.empresa_uuid == empresa_uuid,
                Pago.venta_id.in_(venta_ids)
            )
            .order_by(Pago.id)
        )

        pagos = resultado_pagos.all()

        # =========================
        # AGRUPAR INFORMACION
        # =========================

        devoluciones_por_venta = {}
        devoluciones_por_detalle = {}
        detalles_por_devolucion = {}
        detalles_por_venta = {}
        pagos_por_venta = {}

        for devolucion in devoluciones:
            devoluciones_por_venta.setdefault(
                devolucion.venta_id, []
            ).append(devolucion)

        for detalle in devolucion_detalles:
            detalles_por_devolucion.setdefault(
                detalle.devolucion_id, []
            ).append(detalle)

            devoluciones_por_detalle.setdefault(
                detalle.venta_detalle_id, []
            ).append(detalle)

        for detalle, *_ in detalles:
            detalles_por_venta.setdefault(
                detalle.venta_id, []
            ).append(detalle)

        for pago, metodo_nombre in pagos:
            pagos_por_venta.setdefault(
                pago.venta_id, []
            ).append((pago, metodo_nombre or ""))

        # =========================
        # SERIALIZAR DEVOLUCIONES
        # =========================

        def serializar_detalle_devolucion(dd):
            return {
                "id": str(dd.id),
                "venta_detalle_id": str(dd.venta_detalle_id),
                "producto_id": str(dd.producto_id),
                "cantidad": float(dd.cantidad or 0),
                "precio_unitario": float(dd.precio_unitario or 0),
                "subtotal": float(dd.subtotal or 0),
                "itbis": float(dd.itbis or 0),
                "total": float(dd.total or 0)
            }

        def serializar_devolucion(d):
            return {
                "id": str(d.id),
                "venta_id": str(d.venta_id),
                "cliente_id": str(d.cliente_id) if d.cliente_id else None,
                "caja": str(d.caja) if d.caja else None,
                "ncf": d.ncf,
                "ncf_modificado": d.ncf_modificado,
                "fecha": d.fecha.isoformat() if d.fecha else None,
                "tipo": d.tipo,
                "subtotal": float(d.subtotal or 0),
                "itbis": float(d.itbis or 0),
                "total": float(d.total or 0),
                "motivo": d.motivo,
                "estado": d.estado,
                "usuario_id": str(d.usuario_id) if d.usuario_id else None,
                "detalles": [
                    serializar_detalle_devolucion(dd)
                    for dd in detalles_por_devolucion.get(d.id, [])
                ]
            }

        # =========================
        # CONSTRUIR VENTAS
        # =========================

        ventas = []

        for fila in ventas_base:
            v = fila["venta"]

            devoluciones_venta = devoluciones_por_venta.get(
                v.id, []
            )

            total_devuelto = sum(
                float(d.total or 0)
                for d in devoluciones_venta
            )

            tiene_devolucion = len(devoluciones_venta) > 0

            estado_venta = (
                "devuelta"
                if tiene_devolucion and total_devuelto >= float(v.total or 0) - 0.01
                else v.estado
            )

            productos = []

            for (
                vd,
                producto_nombre,
                es_balanza,
                codigo_interno,
                unidad_nombre,
                permitir_decimal
            ) in detalles:
                if vd.venta_id != v.id:
                    continue

                devoluciones_producto = devoluciones_por_detalle.get(
                    vd.id, []
                )

                cantidad_devuelta = sum(
                    float(dd.cantidad or 0)
                    for dd in devoluciones_producto
                )

                productos.append({
                    "id": str(vd.id),
                    "producto_id": str(vd.producto_id),
                    "cantidad": float(vd.cantidad or 0),
                    "precio_unitario": float(vd.precio_unitario or 0),
                    "descuento_tipo": vd.descuento_tipo,
                    "descuento_porcentaje": float(vd.descuento_porcentaje or 0),
                    "descuento_monto": float(vd.descuento_monto or 0),
                    "descuentos_promocionales": vd.descuentos_promocionales,
                    "subtotal": float(vd.subtotal or 0),
                    "itbis": float(vd.itbis or 0),
                    "total": float(vd.total or 0),
                    "producto_nombre": producto_nombre or "",
                    "es_balanza": bool(es_balanza),
                    "permitir_decimal": bool(permitir_decimal),
                    "unidad_nombre": unidad_nombre or "",
                    "codigo": codigo_interno or "",
                    "cantidad_devuelta": cantidad_devuelta,
                    "cantidad_disponible_devolver": max(
                        0,
                        float(vd.cantidad or 0) - cantidad_devuelta
                    ),
                    "cantidad_devoluciones": len(devoluciones_producto),
                    "tiene_devolucion": len(devoluciones_producto) > 0,
                    "devoluciones": [
                        {
                            "id": str(dd.id),
                            "devolucion_id": str(dd.devolucion_id),
                            "cantidad": float(dd.cantidad or 0),
                            "precio_unitario": float(dd.precio_unitario or 0),
                            "subtotal": float(dd.subtotal or 0),
                            "itbis": float(dd.itbis or 0),
                            "total": float(dd.total or 0),
                            "fecha": d.fecha.isoformat() if d.fecha else None,
                            "tipo": d.tipo,
                            "motivo": d.motivo,
                            "estado": d.estado,
                            "usuario_id": str(d.usuario_id) if d.usuario_id else None
                        }
                        for dd in devoluciones_producto
                        for d in devoluciones_venta
                        if d.id == dd.devolucion_id
                    ]
                })

            pagos_venta = [
                {
                    "id": str(p.id),
                    "metodo_pago_id": str(p.metodo_pago_id) if p.metodo_pago_id else None,
                    "metodo_pago_nombre": metodo_nombre,
                    "monto": float(p.monto or 0),
                    "referencia": p.referencia,
                    "autorizacion": p.autorizacion,
                    "ultimos_4": p.ultimos_4,
                    "banco": p.banco,
                    "observacion": p.observacion,
                    "estado": p.estado,
                    "fecha": p.fecha.isoformat() if p.fecha else None
                }
                for p, metodo_nombre in pagos_por_venta.get(v.id, [])
            ]

            ventas.append({
                "id": str(v.id),
                "cliente_id": str(v.cliente_id) if v.cliente_id else None,
                "cliente_nombre": fila["cliente_nombre"],
                "caja_id": str(v.caja_id) if v.caja_id else None,
                "caja_nombre": fila["caja_nombre"],
                "atendido_por": str(v.atendido_por) if v.atendido_por else None,
                "atendido_por_nombre": fila["atendido_por_nombre"],
                "subtotal": float(v.subtotal or 0),
                "itbis": float(v.itbis or 0),
                "total": float(v.total or 0),
                "descuento_tipo": v.descuento_tipo,
                "descuento_porcentaje": float(v.descuento_porcentaje or 0),
                "descuento_monto": float(v.descuento_monto or 0),
                "monto_pagado": float(v.monto_pagado or 0),
                "monto_pendiente": float(v.monto_pendiente or 0),
                "tipo_pago": v.tipo_pago,
                "condicion_pago": getattr(v, "condicion_pago", None),
                "fecha": v.fecha.isoformat() if v.fecha else None,
                "fecha_vencimiento": v.fecha_vencimiento.isoformat() if v.fecha_vencimiento else None,
                "estado": estado_venta,
                "cambio": float(v.cambio or 0),
                "motivo_anulacion": v.motivo_anulacion,
                "observacion": v.observacion,
                "created_at": v.created_at.isoformat() if v.created_at else None,
                "productos": productos,
                "pagos": pagos_venta,
                "devoluciones": [
                    serializar_devolucion(d)
                    for d in devoluciones_venta
                ],
                "cantidad_devoluciones": len(devoluciones_venta),
                "tiene_devolucion": tiene_devolucion
            })

        return {
            "ok": True,
            "ventas": ventas,
            "paginacion": {
                "pagina": pagina,
                "por_pagina": por_pagina,
                "total": total,
                "total_paginas": total_paginas
            }
        }

    except HTTPException:
        raise

    except Exception as e:
        logger.exception("ERROR LISTANDO VENTAS")

        raise HTTPException(
            status_code=500,
            detail="No se pudieron cargar las ventas"
        )


class AbonarVentaSchema(BaseModel):
    monto: Decimal = Field(gt=0)
    metodo_pago_id: str

class AbonarVentaSchema(BaseModel):
    monto: Decimal = Field(gt=0)
    metodo_pago_id: UUID


@app.post("/ventas/{venta_id}/abonar")
async def abonar_venta(
    venta_id: UUID,
    payload: AbonarVentaSchema,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    token = request.cookies.get(web_access_cookie_name())

    if not token:
        raise HTTPException(
            status_code=401,
            detail="No autenticado"
        )

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        user_id = UUID(token_data["user_id"])
        empresa_uuid = token_data["empresa_uuid"]

    except HTTPException:
        raise

    except (JWTError, ValueError, TypeError, KeyError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    monto = Decimal(str(payload.monto))

    if not monto.is_finite() or monto <= 0:
        raise HTTPException(
            status_code=400,
            detail="El monto debe ser mayor que cero"
        )

    ahora = datetime.now(timezone.utc)

    try:
        q = await db.execute(
            select(Venta).where(
                Venta.id == venta_id,
                Venta.empresa_uuid == empresa_uuid
            ).with_for_update()
        )

        venta = q.scalar_one_or_none()

        if not venta:
            raise HTTPException(
                status_code=404,
                detail="Venta no encontrada"
            )

        pendiente_actual = Decimal(
            str(venta.monto_pendiente or 0)
        )

        pagado_actual = Decimal(
            str(venta.monto_pagado or 0)
        )

        if pendiente_actual <= 0:
            raise HTTPException(
                status_code=400,
                detail="Esta venta no tiene saldo pendiente"
            )

        if monto > pendiente_actual:
            raise HTTPException(
                status_code=400,
                detail="El abono supera el saldo pendiente"
            )

        q = await db.execute(
            select(MetodoPago).where(
                MetodoPago.id == payload.metodo_pago_id,
                MetodoPago.empresa_uuid == empresa_uuid,
                MetodoPago.activo == True
            )
        )

        metodo_pago = q.scalar_one_or_none()

        if not metodo_pago:
            raise HTTPException(
                status_code=404,
                detail="Método de pago no encontrado o inactivo"
            )

        nuevo_pagado = pagado_actual + monto
        nuevo_pendiente = pendiente_actual - monto

        if nuevo_pendiente < 0:
            nuevo_pendiente = Decimal("0")

        nuevo_estado = (
            "pagada"
            if nuevo_pendiente == 0
            else "pendiente"
        )

        pago_cursor = await obtener_siguiente_pagos_cursor(
            db,
            empresa_uuid
        )

        pago = Pago(
            id=uuid.uuid4(),
            empresa_uuid=empresa_uuid,
            cliente_id=venta.cliente_id,
            venta_id=venta.id,
            metodo_pago_id=payload.metodo_pago_id,
            monto=monto,
            estado="aprobado",
            fecha=ahora,
            sync_status="synced",
            version=1,
            created_at=ahora,
            updated_at=ahora,
            sync_cursor=pago_cursor
        )

        db.add(pago)

        venta.monto_pagado = nuevo_pagado
        venta.monto_pendiente = nuevo_pendiente
        venta.estado = nuevo_estado
        venta.sync_status = "synced"
        venta.version = (venta.version or 1) + 1
        venta.sync_cursor = await obtener_siguiente_ventas_cursor(
            db,
            empresa_uuid
        )
        venta.updated_at = ahora

        if venta.cliente_id:
            q = await db.execute(
                select(Cliente).where(
                    Cliente.id == venta.cliente_id,
                    Cliente.empresa_uuid == empresa_uuid
                ).with_for_update()
            )

            cliente = q.scalar_one_or_none()

            if cliente:
                balance_actual = Decimal(
                    str(cliente.balance or 0)
                )

                cliente.balance = max(
                    balance_actual - monto,
                    Decimal("0")
                )

                cliente.estado_credito = (
                    "al_dia"
                    if cliente.balance <= 0
                    else "pendiente"
                )

                cliente.sync_status = "synced"
                cliente.version = (cliente.version or 1) + 1
                cliente.sync_cursor = await obtener_siguiente_clientes_cursor(
                    db,
                    empresa_uuid
                )
                cliente.updated_at = ahora

        q = await db.execute(
            select(Caja).where(
                Caja.usuario_id == user_id,
                Caja.empresa_uuid == empresa_uuid,
                Caja.estado == "abierta"
            ).with_for_update()
        )

        caja = q.scalar_one_or_none()

        if caja:
            movimiento_cursor = await obtener_siguiente_caja_movimientos_cursor(
                db,
                empresa_uuid
            )

            movimiento = CajaMovimiento(
                id=uuid.uuid4(),
                empresa_uuid=empresa_uuid,
                caja_id=caja.id,
                usuario_id=user_id,
                venta_id=venta.id,
                tipo="ingreso",
                monto=monto,
                descripcion=f"Abono venta #{str(venta.id)[-6:]}",
                requiere_autorizacion=False,
                estado_autorizacion="no_requiere",
                sync_status="synced",
                sync_cursor=movimiento_cursor
            )

            db.add(movimiento)

        await db.commit()

        await db.refresh(venta)
        await db.refresh(pago)

        return {
            "ok": True,
            "venta_id": str(venta.id),
            "pago_id": str(pago.id),
            "monto_abono": float(monto),
            "monto_pagado": float(venta.monto_pagado),
            "monto_pendiente": float(venta.monto_pendiente),
            "estado": venta.estado,
            "sync_cursor": venta.sync_cursor
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception:
        await db.rollback()
        logger.exception("ERROR ABONANDO VENTA")

        raise HTTPException(
            status_code=500,
            detail="Error interno al registrar el abono"
        )

def numero_devolucion(valor):
    if valor is None:
        return Decimal("0")

    try:
        numero = Decimal(str(valor))
    except Exception:
        raise ValueError("Se encontró un importe numérico inválido")

    if not numero.is_finite():
        raise ValueError("Se encontró un importe numérico inválido")

    return numero


def redondear_devolucion(valor):
    return numero_devolucion(valor).quantize(
        Decimal("0.01"),
        rounding=ROUND_HALF_UP
    )


def casi_igual_devolucion(a, b):
    return (
        abs(
            redondear_devolucion(a) -
            redondear_devolucion(b)
        ) <= Decimal("0.01")
    )


def reconstruir_importes_originales(venta, detalles):

    if not detalles:
        raise ValueError("La venta no contiene detalles para devolver")

    total_venta = redondear_devolucion(venta["total"])
    itbis_venta = redondear_devolucion(venta["itbis"])
    descuento_cabecera = redondear_devolucion(
        venta["descuento_monto"]
    )

    def sumar(campo):
        return redondear_devolucion(
            sum(
                (
                    numero_devolucion(d.get(campo))
                    for d in detalles
                ),
                Decimal("0")
            )
        )

    itbis_detalles = sumar("itbis")
    descuentos_individuales = sumar("descuento_monto")

    def resolver_base_desde_total(total, tasa):

        total = redondear_devolucion(total)
        tasa = numero_devolucion(tasa)

        if total < 0:
            raise ValueError("Se encontró un total negativo en un producto")

        if tasa <= 0:
            return total

        total_centavos = int(total * 100)

        aproximado = int(
            (
                Decimal(total_centavos) /
                (Decimal("1") + tasa / 100)
            ).quantize(
                Decimal("1"),
                rounding=ROUND_HALF_UP
            )
        )

        mejor_base = None
        menor_diferencia = None

        for base in range(
            max(0, aproximado - 5),
            min(total_centavos, aproximado + 5) + 1
        ):
            impuesto = int(
                (
                    Decimal(base) * tasa / 100
                ).quantize(
                    Decimal("1"),
                    rounding=ROUND_HALF_UP
                )
            )

            diferencia = abs(
                base + impuesto - total_centavos
            )

            if (
                menor_diferencia is None
                or diferencia < menor_diferencia
            ):
                menor_diferencia = diferencia
                mejor_base = base

            if diferencia == 0:
                break

        if mejor_base is None or menor_diferencia > 1:
            raise ValueError(
                "No se pudo reconstruir la base imponible de un producto"
            )

        return Decimal(mejor_base) / 100

    def validar_datos_fiscales_guardados():

        for d in detalles:

            base = redondear_devolucion(d.get("base_imponible"))
            itbis_neto = redondear_devolucion(d.get("itbis_neto"))
            itbis = redondear_devolucion(d.get("itbis"))
            reduccion = redondear_devolucion(d.get("reduccion_itbis"))
            descuento_global = redondear_devolucion(
                d.get("descuento_global_asignado")
            )

            subtotal = redondear_devolucion(d.get("subtotal"))
            total = redondear_devolucion(d.get("total"))

            # Los campos fiscales tienen DEFAULT 0.
            # Por eso no basta con comprobar que no sean NULL.
            # Deben coincidir matemáticamente con los importes de la línea.

            if (
                base < 0
                or itbis_neto < 0
                or reduccion < 0
                or descuento_global < 0
            ):
                return False

            if not casi_igual_devolucion(
                base + itbis_neto,
                total
            ):
                return False

            if not casi_igual_devolucion(
                itbis - itbis_neto,
                reduccion
            ):
                return False

            if not casi_igual_devolucion(
                subtotal - base,
                descuento_global
            ):
                return False

        suma_itbis = sumar("itbis")

        suma_base = redondear_devolucion(
            sum(
                (
                    numero_devolucion(d.get("base_imponible"))
                    for d in detalles
                ),
                Decimal("0")
            )
        )

        suma_itbis_neto = redondear_devolucion(
            sum(
                (
                    numero_devolucion(d.get("itbis_neto"))
                    for d in detalles
                ),
                Decimal("0")
            )
        )

        suma_global = redondear_devolucion(
            sum(
                (
                    numero_devolucion(d.get("descuento_global_asignado"))
                    for d in detalles
                ),
                Decimal("0")
            )
        )

        suma_reduccion = redondear_devolucion(
            sum(
                (
                    numero_devolucion(d.get("reduccion_itbis"))
                    for d in detalles
                ),
                Decimal("0")
            )
        )

        return (
            casi_igual_devolucion(
                suma_base + suma_itbis_neto,
                total_venta
            )
            and casi_igual_devolucion(
                suma_itbis,
                itbis_venta
            )
            and casi_igual_devolucion(
                descuentos_individuales +
                suma_global +
                suma_reduccion,
                descuento_cabecera
            )
        )

    datos_nuevos_consistentes = validar_datos_fiscales_guardados()

    importes_reconstruidos = []

    if datos_nuevos_consistentes:

        for detalle in detalles:

            base = redondear_devolucion(
                detalle["base_imponible"]
            )

            itbis_neto = redondear_devolucion(
                detalle["itbis_neto"]
            )

            itbis_original = redondear_devolucion(
                detalle["itbis"]
            )

            importes_reconstruidos.append({
                **detalle,
                "base_imponible": base,
                "descuento_global_asignado": redondear_devolucion(
                    detalle["descuento_global_asignado"]
                ),
                "itbis_original": itbis_original,
                "itbis_neto": itbis_neto,
                "reduccion_itbis": redondear_devolucion(
                    detalle["reduccion_itbis"]
                ),
                "subtotal_reembolsable": base,
                "itbis_reembolsable": itbis_neto,
                "total_reembolsable": redondear_devolucion(
                    detalle["total"]
                )
            })

    else:

        detalle_guarda_itbis_original = casi_igual_devolucion(
            itbis_detalles,
            itbis_venta
        )

        for detalle in detalles:

            subtotal = redondear_devolucion(
                detalle["subtotal"]
            )

            total = redondear_devolucion(
                detalle["total"]
            )

            impuesto_guardado = redondear_devolucion(
                detalle["itbis"]
            )

            bruto_original = redondear_devolucion(
                numero_devolucion(detalle["cantidad"]) *
                numero_devolucion(detalle["precio_unitario"])
            )

            tasa = numero_devolucion(
                detalle["tasa_itbis"]
            )

            if detalle_guarda_itbis_original:

                itbis_original = impuesto_guardado

                base_imponible = resolver_base_desde_total(
                    total,
                    tasa
                )

                itbis_neto = redondear_devolucion(
                    total - base_imponible
                )

            else:

                itbis_neto = impuesto_guardado

                base_imponible = redondear_devolucion(
                    total - itbis_neto
                )

                itbis_original = redondear_devolucion(
                    bruto_original * tasa / 100
                )

            descuento_global_asignado = redondear_devolucion(
                subtotal - base_imponible
            )

            reduccion_itbis = redondear_devolucion(
                itbis_original - itbis_neto
            )

            importes_reconstruidos.append({
                **detalle,
                "base_imponible": base_imponible,
                "descuento_global_asignado": descuento_global_asignado,
                "itbis_original": itbis_original,
                "itbis_neto": itbis_neto,
                "reduccion_itbis": reduccion_itbis,
                "subtotal_reembolsable": base_imponible,
                "itbis_reembolsable": itbis_neto,
                "total_reembolsable": total
            })

    itbis_original_reconstruido = redondear_devolucion(
        sum(
            (
                numero_devolucion(d["itbis_original"])
                for d in importes_reconstruidos
            ),
            Decimal("0")
        )
    )

    descuento_global_reconstruido = redondear_devolucion(
        sum(
            (
                numero_devolucion(d["descuento_global_asignado"])
                for d in importes_reconstruidos
            ),
            Decimal("0")
        )
    )

    reduccion_itbis_total = redondear_devolucion(
        sum(
            (
                numero_devolucion(d["reduccion_itbis"])
                for d in importes_reconstruidos
            ),
            Decimal("0")
        )
    )

    total_reconstruido = redondear_devolucion(
        sum(
            (
                numero_devolucion(d["total_reembolsable"])
                for d in importes_reconstruidos
            ),
            Decimal("0")
        )
    )

    descuento_total_reconstruido = redondear_devolucion(
        descuentos_individuales +
        descuento_global_reconstruido +
        reduccion_itbis_total
    )

    importes_fiscales_consistentes = (
        casi_igual_devolucion(
            total_reconstruido,
            total_venta
        )
        and casi_igual_devolucion(
            itbis_original_reconstruido,
            itbis_venta
        )
        and casi_igual_devolucion(
            descuento_total_reconstruido,
            descuento_cabecera
        )
        and all(
            (
                numero_devolucion(d["base_imponible"]) >= 0
                and numero_devolucion(d["itbis_neto"]) >= 0
                and numero_devolucion(d["descuento_global_asignado"]) >= 0
                and numero_devolucion(d["reduccion_itbis"]) >= 0
                and casi_igual_devolucion(
                    numero_devolucion(d["base_imponible"]) +
                    numero_devolucion(d["itbis_neto"]),
                    d["total_reembolsable"]
                )
                and casi_igual_devolucion(
                    numero_devolucion(d["itbis_original"]) -
                    numero_devolucion(d["itbis_neto"]),
                    d["reduccion_itbis"]
                )
                and casi_igual_devolucion(
                    numero_devolucion(d["subtotal"]) -
                    numero_devolucion(d["base_imponible"]),
                    d["descuento_global_asignado"]
                )
            )
            for d in importes_reconstruidos
        )
    )

    if not importes_fiscales_consistentes:

        logger.error(
            "ERROR RECONSTRUYENDO DEVOLUCIÓN: %s",
            {
                "total_venta": str(total_venta),
                "total_reconstruido": str(total_reconstruido),
                "itbis_venta": str(itbis_venta),
                "itbis_reconstruido": str(itbis_original_reconstruido),
                "descuento_cabecera": str(descuento_cabecera),
                "descuento_reconstruido": str(descuento_total_reconstruido),
                "descuentos_individuales": str(descuentos_individuales),
                "descuento_global": str(descuento_global_reconstruido),
                "reduccion_itbis": str(reduccion_itbis_total),
                "datos_fiscales_guardados": datos_nuevos_consistentes
            }
        )

        raise ValueError(
            "No se puede reconstruir con seguridad el descuento de esta venta. "
            "Revise sus importes fiscales antes de procesar una devolución."
        )

    resultado = []

    for detalle in importes_reconstruidos:

        bruto_original = redondear_devolucion(
            numero_devolucion(detalle["cantidad"]) *
            numero_devolucion(detalle["precio_unitario"])
        )

        descuento_individual_original = redondear_devolucion(
            bruto_original -
            numero_devolucion(detalle["subtotal"])
        )

        descuento_individual_registrado = redondear_devolucion(
            detalle["descuento_monto"]
        )

        resultado.append({
            **detalle,
            "descuento_individual_reconstruible": (
                descuento_individual_original >= 0
                and casi_igual_devolucion(
                    descuento_individual_original,
                    descuento_individual_registrado
                )
            )
        })

    return resultado


@app.get("/ventas/{venta_id}/previsualizar-devolucion")
async def previsualizar_devolucion(
    venta_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    import json

    token = request.cookies.get(web_access_cookie_name())

    if not token:
        raise HTTPException(
            status_code=401,
            detail="No autenticado"
        )

    try:
        token_data = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )

        if token_data.get("typ") != "access":
            raise HTTPException(
                status_code=401,
                detail="Token inválido"
            )

        empresa_uuid = token_data.get("empresa_uuid")

    except HTTPException:
        raise

    except (JWTError, ValueError, TypeError, KeyError):
        raise HTTPException(
            status_code=401,
            detail="Sesión inválida o expirada"
        )

    if not empresa_uuid:
        raise HTTPException(
            status_code=401,
            detail="La sesión no contiene una empresa válida"
        )

    try:

        q = await db.execute(
            select(Venta).where(
                Venta.id == venta_id,
                Venta.empresa_uuid == empresa_uuid,
                Venta.deleted_at.is_(None)
            )
        )

        venta = q.scalar_one_or_none()

        if not venta:
            raise HTTPException(
                status_code=404,
                detail="La venta no existe"
            )

        q = await db.execute(
            text("""
                WITH devoluciones_acumuladas AS (
                    SELECT
                        dd.venta_detalle_id,
                        SUM(dd.cantidad) AS cantidad_devuelta,
                        SUM(dd.subtotal) AS subtotal_devuelto,
                        SUM(dd.itbis) AS itbis_devuelto,
                        SUM(dd.total) AS total_devuelto
                    FROM devolucion_detalle dd
                    INNER JOIN devoluciones d
                        ON d.id = dd.devolucion_id
                        AND d.empresa_uuid = dd.empresa_uuid
                    WHERE dd.empresa_uuid = :empresa_uuid
                        AND d.empresa_uuid = :empresa_uuid
                        AND d.estado = 'completada'
                        AND d.deleted_at IS NULL
                        AND dd.deleted_at IS NULL
                    GROUP BY dd.venta_detalle_id
                )

                SELECT
                    vd.id,
                    vd.empresa_uuid,
                    vd.venta_id,
                    vd.producto_id,
                    COALESCE(p.nombre, 'Producto') AS producto_nombre,
                    vd.cantidad,
                    vd.precio_unitario,
                    vd.descuento_tipo,
                    vd.descuento_porcentaje,
                    vd.descuento_monto,
                    vd.descuentos_promocionales,
                    vd.tasa_itbis,
                    vd.subtotal,
                    vd.itbis,
                    vd.itbis_neto,
                    vd.reduccion_itbis,
                    vd.base_imponible,
                    vd.descuento_global_asignado,
                    vd.total,

                    COALESCE(da.cantidad_devuelta, 0)
                        AS cantidad_devuelta,

                    COALESCE(da.subtotal_devuelto, 0)
                        AS subtotal_devuelto,

                    COALESCE(da.itbis_devuelto, 0)
                        AS itbis_devuelto,

                    COALESCE(da.total_devuelto, 0)
                        AS total_devuelto

                FROM venta_detalle vd

                LEFT JOIN productos p
                    ON p.id = vd.producto_id
                    AND p.empresa_uuid = vd.empresa_uuid

                LEFT JOIN devoluciones_acumuladas da
                    ON da.venta_detalle_id = vd.id

                WHERE vd.venta_id = :venta_id
                    AND vd.empresa_uuid = :empresa_uuid
                    AND vd.deleted_at IS NULL

                ORDER BY vd.created_at, vd.id
            """),
            {
                "venta_id": venta_id,
                "empresa_uuid": empresa_uuid
            }
        )

        detalles_originales = [
            dict(detalle)
            for detalle in q.mappings().all()
        ]

        venta_original = {
            "total": venta.total,
            "itbis": venta.itbis,
            "descuento_monto": venta.descuento_monto
        }

        detalles_reconstruidos = reconstruir_importes_originales(
            venta_original,
            detalles_originales
        )

        detalles = []

        campos_numericos = [
            "cantidad",
            "cantidad_devuelta",
            "precio_unitario",
            "descuento_monto",
            "descuento_global_asignado",
            "base_imponible",
            "itbis_neto",
            "reduccion_itbis",
            "subtotal",
            "itbis",
            "total",
            "subtotal_devuelto",
            "itbis_devuelto",
            "total_devuelto",
            "subtotal_reembolsable",
            "itbis_reembolsable",
            "total_reembolsable",
            "itbis_original",
            "descuento_porcentaje",
            "tasa_itbis"
        ]

        for detalle in detalles_reconstruidos:

            resultado = {
                **detalle,
                "id": str(detalle["id"]),
                "empresa_uuid": str(detalle["empresa_uuid"]),
                "venta_id": str(detalle["venta_id"]),
                "producto_id": (
                    str(detalle["producto_id"])
                    if detalle["producto_id"]
                    else None
                )
            }

            promociones = resultado.get(
                "descuentos_promocionales"
            )

            if isinstance(promociones, str):
                try:
                    promociones = json.loads(promociones)
                except (ValueError, TypeError):
                    promociones = []

            resultado["descuentos_promocionales"] = (
                promociones
                if isinstance(promociones, list)
                else []
            )

            for campo in campos_numericos:
                if campo in resultado:
                    resultado[campo] = float(
                        numero_devolucion(resultado[campo])
                    )

            resultado["descuento_individual_reconstruible"] = bool(
                resultado["descuento_individual_reconstruible"]
            )

            detalles.append(resultado)

        return {
            "ok": True,
            "productos": detalles
        }

    except HTTPException:
        raise

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail=str(error)
        )

    except Exception:
        logger.exception(
            "ERROR PREVISUALIZANDO DEVOLUCIÓN"
        )

        raise HTTPException(
            status_code=500,
            detail="No se pudo calcular la vista previa de la devolución"
        )
   


@app.post("/devoluciones")
async def crear_devolucion_endpoint(
    request: Request,
    payload: dict,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        if payload.get("empresa_uuid") and str(payload["empresa_uuid"]) != str(empresa_uuid):
            raise HTTPException(
                status_code=403,
                detail="La empresa enviada no corresponde al usuario autenticado"
            )

        try:
            devolucion_id = UUID(str(payload["id"]))
            venta_id = UUID(str(payload["venta_id"]))
            caja_id = UUID(str(payload["caja"]))

            cliente_id = (
                UUID(str(payload["cliente_id"]))
                if payload.get("cliente_id")
                else None
            )

            usuario_id = (
                UUID(str(payload["usuario_id"]))
                if payload.get("usuario_id")
                else None
            )

        except (KeyError, ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail="Los identificadores de la devolución no son válidos"
            )

        q = await db.execute(
            select(Devolucion).where(
                Devolucion.id == devolucion_id,
                Devolucion.empresa_uuid == empresa_uuid
            )
        )

        devolucion_existente = q.scalar_one_or_none()

        if devolucion_existente:
            return {
                "ok": True,
                "message": "La devolución ya existe",
                "id": str(devolucion_existente.id)
            }

        def convertir_decimal(valor):
            resultado = Decimal(str(valor if valor is not None else 0))

            if not resultado.is_finite():
                raise HTTPException(
                    status_code=400,
                    detail="La devolución contiene un importe no válido"
                )

            return resultado

        detalles = payload.get("detalles", [])

        if not isinstance(detalles, list):
            raise HTTPException(
                status_code=400,
                detail="Los detalles de la devolución deben ser una lista"
            )

        sync_cursor = await obtener_siguiente_devoluciones_cursor(
            db,
            empresa_uuid
        )

        devolucion = Devolucion(
            id=devolucion_id,
            empresa_uuid=empresa_uuid,
            venta_id=venta_id,
            cliente_id=cliente_id,
            caja=caja_id,
            ncf=payload.get("ncf"),
            ncf_modificado=payload.get("ncf_modificado"),
            fecha=(
                parse_datetime(payload["fecha"])
                if payload.get("fecha")
                else None
            ),
            tipo=payload.get("tipo", "parcial"),
            subtotal=convertir_decimal(payload.get("subtotal", 0)),
            itbis=convertir_decimal(payload.get("itbis", 0)),
            total=convertir_decimal(payload.get("total", 0)),
            motivo=payload.get("motivo"),
            estado=payload.get("estado", "completada"),
            usuario_id=usuario_id,
            sync_status="synced",
            deleted_at=(
                parse_datetime(payload["deleted_at"])
                if payload.get("deleted_at")
                else None
            ),
            created_at=(
                parse_datetime(payload["created_at"])
                if payload.get("created_at")
                else None
            ),
            updated_at=(
                parse_datetime(payload["updated_at"])
                if payload.get("updated_at")
                else None
            ),
            sync_cursor=sync_cursor
        )

        db.add(devolucion)

        await db.flush()

        detalles_creados = 0

        for detalle_data in detalles:

            try:
                detalle_id = UUID(str(detalle_data["id"]))
                venta_detalle_id = UUID(
                    str(detalle_data["venta_detalle_id"])
                )
                producto_id = UUID(
                    str(detalle_data["producto_id"])
                )

            except (KeyError, ValueError, TypeError):
                raise HTTPException(
                    status_code=400,
                    detail="Un detalle contiene identificadores no válidos"
                )

            q_detalle = await db.execute(
                select(DevolucionDetalle).where(
                    DevolucionDetalle.id == detalle_id,
                    DevolucionDetalle.empresa_uuid == empresa_uuid
                )
            )

            detalle_existente = q_detalle.scalar_one_or_none()

            if detalle_existente:
                continue

            detalle_cursor = (
                await obtener_siguiente_devolucion_detalle_cursor(
                    db,
                    empresa_uuid
                )
            )

            detalle = DevolucionDetalle(
                id=detalle_id,
                empresa_uuid=empresa_uuid,
                devolucion_id=devolucion_id,
                venta_detalle_id=venta_detalle_id,
                producto_id=producto_id,
                cantidad=convertir_decimal(
                    detalle_data.get("cantidad", 0)
                ),
                precio_unitario=convertir_decimal(
                    detalle_data.get("precio_unitario", 0)
                ),
                subtotal=convertir_decimal(
                    detalle_data.get("subtotal", 0)
                ),
                itbis=convertir_decimal(
                    detalle_data.get("itbis", 0)
                ),
                total=convertir_decimal(
                    detalle_data.get("total", 0)
                ),
                sync_status="synced",
                sync_cursor=detalle_cursor,
                deleted_at=(
                    parse_datetime(detalle_data["deleted_at"])
                    if detalle_data.get("deleted_at")
                    else None
                ),
                created_at=(
                    parse_datetime(detalle_data["created_at"])
                    if detalle_data.get("created_at")
                    else None
                ),
                updated_at=(
                    parse_datetime(detalle_data["updated_at"])
                    if detalle_data.get("updated_at")
                    else None
                )
            )

            db.add(detalle)
            detalles_creados += 1

        await db.commit()

        return {
            "ok": True,
            "message": "Devolución creada correctamente",
            "data": {
                "id": str(devolucion_id),
                "venta_id": str(venta_id),
                "detalles_creados": detalles_creados,
                "sync_cursor": sync_cursor
            }
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception as e:
        await db.rollback()
        print("ERROR CREANDO DEVOLUCIÓN:", str(e))

        raise HTTPException(
            status_code=500,
            detail="Error interno al crear la devolución"
        )



def redondear(valor):
    return float(
        Decimal(str(valor or 0)).quantize(
            Decimal("0.01"),
            rounding=ROUND_HALF_UP
        )
    )


def numero(valor):
    return float(valor or 0)


def casi_igual(a, b):
    return abs(redondear(a) - redondear(b)) < 0.001


def reconstruir_importes_originales(venta, detalles):

    def sumar(campo):
        return redondear(
            sum(numero(d.get(campo)) for d in detalles)
        )

    if not detalles:
        raise ValueError(
            "La venta no contiene detalles para devolver"
        )

    total_venta = redondear(venta["total"])
    itbis_original_venta = redondear(venta["itbis"])
    descuento_cabecera = redondear(venta["descuento_monto"])

    itbis_detalles_guardado = sumar("itbis")
    descuentos_individuales = sumar("descuento_monto")

    def resolver_base_desde_total(total, tasa):

        total_centavos = round(redondear(total) * 100)
        tasa = numero(tasa)

        if tasa <= 0:
            return total_centavos / 100

        aproximado = round(
            total_centavos / (1 + tasa / 100)
        )

        mejor_base = None
        menor_diferencia = float("inf")

        for base in range(
            max(0, aproximado - 3),
            min(total_centavos, aproximado + 3) + 1
        ):
            impuesto = int(
                Decimal(str(base * tasa / 100)).quantize(
                    Decimal("1"),
                    rounding=ROUND_HALF_UP
                )
            )

            diferencia = abs(
                base + impuesto - total_centavos
            )

            if diferencia < menor_diferencia:
                menor_diferencia = diferencia
                mejor_base = base

            if diferencia == 0:
                break

        if mejor_base is None or menor_diferencia > 1:
            raise ValueError(
                "No se pudo reconstruir la base imponible de un producto"
            )

        return mejor_base / 100

    campos_fiscales = [
        "base_imponible",
        "itbis_neto",
        "descuento_global_asignado",
        "reduccion_itbis"
    ]

    campos_disponibles = all(
        all(d.get(campo) is not None for campo in campos_fiscales)
        for d in detalles
    )

    datos_consistentes = campos_disponibles and all(
        numero(d["base_imponible"]) >= -0.001
        and numero(d["itbis_neto"]) >= -0.001
        and casi_igual(
            numero(d["base_imponible"]) +
            numero(d["itbis_neto"]),
            d["total"]
        )
        and casi_igual(
            numero(d["itbis"]) - numero(d["itbis_neto"]),
            d["reduccion_itbis"]
        )
        and casi_igual(
            numero(d["subtotal"]) -
            numero(d["base_imponible"]),
            d["descuento_global_asignado"]
        )
        for d in detalles
    )

    reconstruidos = []

    if datos_consistentes:

        for d in detalles:
            base = redondear(d["base_imponible"])
            itbis_neto = redondear(d["itbis_neto"])

            reconstruidos.append({
                **d,
                "base_imponible": base,
                "descuento_global_asignado": redondear(
                    d["descuento_global_asignado"]
                ),
                "itbis_original": redondear(d["itbis"]),
                "itbis_neto": itbis_neto,
                "reduccion_itbis": redondear(
                    d["reduccion_itbis"]
                ),
                "subtotal_reembolsable": base,
                "itbis_reembolsable": itbis_neto,
                "total_reembolsable": redondear(d["total"])
            })

    else:

        detalle_guarda_itbis_original = casi_igual(
            itbis_detalles_guardado,
            itbis_original_venta
        )

        for d in detalles:

            subtotal = redondear(d["subtotal"])
            total = redondear(d["total"])
            impuesto_guardado = redondear(d["itbis"])

            bruto_original = redondear(
                numero(d["cantidad"]) *
                numero(d["precio_unitario"])
            )

            tasa = numero(d["tasa_itbis"])

            if detalle_guarda_itbis_original:

                itbis_original = impuesto_guardado

                base = resolver_base_desde_total(
                    total,
                    tasa
                )

                itbis_neto = redondear(total - base)

            else:

                itbis_neto = impuesto_guardado
                base = redondear(total - itbis_neto)

                itbis_original = redondear(
                    bruto_original * tasa / 100
                )

            descuento_global = redondear(
                subtotal - base
            )

            reduccion = redondear(
                itbis_original - itbis_neto
            )

            reconstruidos.append({
                **d,
                "base_imponible": base,
                "descuento_global_asignado": descuento_global,
                "itbis_original": itbis_original,
                "itbis_neto": itbis_neto,
                "reduccion_itbis": reduccion,
                "subtotal_reembolsable": base,
                "itbis_reembolsable": itbis_neto,
                "total_reembolsable": total
            })

    itbis_reconstruido = redondear(
        sum(numero(d["itbis_original"]) for d in reconstruidos)
    )

    descuento_global = redondear(
        sum(numero(d["descuento_global_asignado"]) for d in reconstruidos)
    )

    reduccion_total = redondear(
        sum(numero(d["reduccion_itbis"]) for d in reconstruidos)
    )

    total_reconstruido = redondear(
        sum(numero(d["total_reembolsable"]) for d in reconstruidos)
    )

    descuento_total = redondear(
        descuentos_individuales +
        descuento_global +
        reduccion_total
    )

    consistente = (
        casi_igual(total_reconstruido, total_venta)
        and casi_igual(itbis_reconstruido, itbis_original_venta)
        and casi_igual(descuento_total, descuento_cabecera)
        and all(
            numero(d["base_imponible"]) >= -0.001
            and numero(d["itbis_neto"]) >= -0.001
            and numero(d["descuento_global_asignado"]) >= -0.001
            and numero(d["reduccion_itbis"]) >= -0.001
            and casi_igual(
                numero(d["base_imponible"]) +
                numero(d["itbis_neto"]),
                d["total_reembolsable"]
            )
            and casi_igual(
                numero(d["itbis_original"]) -
                numero(d["itbis_neto"]),
                d["reduccion_itbis"]
            )
            and casi_igual(
                numero(d["subtotal"]) -
                numero(d["base_imponible"]),
                d["descuento_global_asignado"]
            )
            for d in reconstruidos
        )
    )

    if not consistente:
        print(
            "ERROR RECONSTRUYENDO DEVOLUCIÓN:",
            {
                "total_venta": total_venta,
                "total_reconstruido": total_reconstruido,
                "itbis_original": itbis_original_venta,
                "itbis_reconstruido": itbis_reconstruido,
                "descuento_cabecera": descuento_cabecera,
                "descuento_reconstruido": descuento_total
            }
        )

        raise ValueError(
            "No se puede reconstruir con seguridad el descuento de esta venta histórica. Revise sus importes fiscales antes de procesar una devolución."
        )

    resultado = []

    for d in reconstruidos:

        bruto = redondear(
            numero(d["cantidad"]) *
            numero(d["precio_unitario"])
        )

        descuento_individual = redondear(
            bruto - numero(d["subtotal"])
        )

        descuento_registrado = redondear(
            d["descuento_monto"]
        )

        resultado.append({
            **d,
            "descuento_individual_reconstruible": (
                descuento_individual >= -0.001
                and casi_igual(
                    descuento_individual,
                    descuento_registrado
                )
            )
        })

    return resultado


def calcular_importe_devolucion(
    detalle,
    cantidad_solicitada
):

    cantidad_vendida = numero(detalle["cantidad"])
    cantidad_devuelta = numero(detalle["cantidad_devuelta"])

    cantidad_disponible = max(
        cantidad_vendida - cantidad_devuelta,
        0
    )

    if (
        cantidad_vendida <= 0
        or cantidad_solicitada <= 0
        or cantidad_solicitada > cantidad_disponible + 0.000001
    ):
        raise ValueError(
            "La cantidad solicitada supera la cantidad disponible para devolver"
        )

    subtotal_original = redondear(
        detalle["subtotal_reembolsable"]
    )

    itbis_original = redondear(
        detalle.get("itbis_reembolsable")
        if detalle.get("itbis_reembolsable") is not None
        else detalle.get("itbis_neto", detalle.get("itbis"))
    )

    total_original = redondear(
        detalle.get("total_reembolsable")
        if detalle.get("total_reembolsable") is not None
        else subtotal_original + itbis_original
    )

    subtotal_devuelto = redondear(
        detalle["subtotal_devuelto"]
    )

    itbis_devuelto = redondear(
        detalle["itbis_devuelto"]
    )

    total_devuelto = redondear(
        detalle["total_devuelto"]
    )

    if (
        subtotal_devuelto > subtotal_original + 0.001
        or itbis_devuelto > itbis_original + 0.001
        or total_devuelto > total_original + 0.001
    ):
        raise ValueError(
            "Las devoluciones anteriores exceden el importe original de una línea; requiere revisión manual"
        )

    agota_linea = (
        abs(cantidad_solicitada - cantidad_disponible) < 0.000001
    )

    def proporcional(importe):
        return redondear(
            importe * cantidad_solicitada / cantidad_vendida
        )

    subtotal = (
        redondear(subtotal_original - subtotal_devuelto)
        if agota_linea
        else min(
            proporcional(subtotal_original),
            redondear(subtotal_original - subtotal_devuelto)
        )
    )

    itbis = (
        redondear(itbis_original - itbis_devuelto)
        if agota_linea
        else min(
            proporcional(itbis_original),
            redondear(itbis_original - itbis_devuelto)
        )
    )

    total = redondear(subtotal + itbis)

    if total > redondear(total_original - total_devuelto) + 0.001:
        raise ValueError(
            "El importe de la devolución excede el saldo reembolsable de una línea"
        )

    return {
        "subtotal": subtotal,
        "itbis": itbis,
        "total": total
    }


@app.post("/ventas/{venta_id}/devolver")
async def crear_devolucion(
    venta_id: UUID,
    payload: dict,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    etapa = "Autenticando usuario"
    usuario_id = None
    empresa_uuid = None

    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid
        usuario_id = usuario.id

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        if payload.get("empresa_uuid"):
            if str(payload["empresa_uuid"]) != str(empresa_uuid):
                raise HTTPException(
                    status_code=403,
                    detail="La empresa enviada no corresponde al usuario autenticado"
                )

        if payload.get("venta_id"):
            if str(payload["venta_id"]) != str(venta_id):
                raise HTTPException(
                    status_code=400,
                    detail="El identificador de venta no coincide"
                )

        items = payload.get("items", [])
        motivo = str(payload.get("motivo") or "").strip()

        if not isinstance(items, list) or not items:
            raise HTTPException(
                status_code=400,
                detail="No se seleccionaron productos para devolver"
            )

        await db.execute(text("SELECT 1"))

        etapa = "Consultando y bloqueando la venta"

        venta_resultado = await db.execute(
            text("""
                SELECT
                    id,
                    empresa_uuid,
                    cliente_id,
                    total,
                    subtotal,
                    itbis,
                    descuento_tipo,
                    descuento_porcentaje,
                    descuento_monto,
                    monto_pagado,
                    monto_pendiente,
                    tipo_pago,
                    estado,
                    fecha
                FROM ventas
                WHERE id = :venta_id
                AND empresa_uuid = :empresa_uuid
                FOR UPDATE
            """),
            {
                "venta_id": venta_id,
                "empresa_uuid": empresa_uuid
            }
        )

        venta = venta_resultado.mappings().first()

        if not venta:
            raise HTTPException(
                status_code=404,
                detail="La venta no existe"
            )

        venta = dict(venta)

        if venta["estado"] == "anulada":
            raise HTTPException(
                status_code=400,
                detail="No se puede devolver una venta anulada"
            )

        etapa = "Validando productos solicitados"

        solicitudes = {}

        for item in items:
            if not isinstance(item, dict):
                raise HTTPException(
                    status_code=400,
                    detail="Uno de los productos enviados no es válido"
                )

            detalle_id = item.get("venta_detalle_id") or item.get("id")

            if not detalle_id:
                raise HTTPException(
                    status_code=400,
                    detail="Uno de los productos no tiene venta_detalle_id"
                )

            try:
                detalle_id = UUID(str(detalle_id))
                cantidad = Decimal(str(item.get("cantidad", 0)))
            except (ValueError, TypeError, ArithmeticError):
                raise HTTPException(
                    status_code=400,
                    detail="La cantidad o el identificador de un producto no son válidos"
                )

            if not cantidad.is_finite():
                raise HTTPException(
                    status_code=400,
                    detail="La cantidad contiene un valor no válido"
                )

            if cantidad <= 0:
                continue

            if detalle_id in solicitudes:
                raise HTTPException(
                    status_code=400,
                    detail="Un detalle de venta solo puede devolverse una vez por operación"
                )

            solicitudes[detalle_id] = float(cantidad)

        if not solicitudes:
            raise HTTPException(
                status_code=400,
                detail="No hay cantidades válidas para devolver"
            )

        etapa = "Consultando y bloqueando detalles de la venta"

        detalles_resultado = await db.execute(
            text("""
                SELECT
                    vd.id,
                    vd.venta_id,
                    vd.empresa_uuid,
                    vd.producto_id,
                    vd.cantidad,
                    vd.precio_unitario,
                    vd.descuento_tipo,
                    vd.descuento_porcentaje,
                    vd.descuento_monto,
                    vd.descuentos_promocionales,
                    vd.tasa_itbis,
                    vd.subtotal,
                    vd.descuento_global_asignado,
                    vd.base_imponible,
                    vd.itbis,
                    vd.itbis_neto,
                    vd.reduccion_itbis,
                    vd.total,
                    vd.created_at,

                    COALESCE((
                        SELECT SUM(dd.cantidad)
                        FROM devolucion_detalle dd
                        INNER JOIN devoluciones d
                            ON d.id = dd.devolucion_id
                        WHERE dd.venta_detalle_id = vd.id
                        AND dd.empresa_uuid = vd.empresa_uuid
                        AND d.estado = 'completada'
                    ), 0) AS cantidad_devuelta,

                    COALESCE((
                        SELECT SUM(dd.subtotal)
                        FROM devolucion_detalle dd
                        INNER JOIN devoluciones d
                            ON d.id = dd.devolucion_id
                        WHERE dd.venta_detalle_id = vd.id
                        AND dd.empresa_uuid = vd.empresa_uuid
                        AND d.estado = 'completada'
                    ), 0) AS subtotal_devuelto,

                    COALESCE((
                        SELECT SUM(dd.itbis)
                        FROM devolucion_detalle dd
                        INNER JOIN devoluciones d
                            ON d.id = dd.devolucion_id
                        WHERE dd.venta_detalle_id = vd.id
                        AND dd.empresa_uuid = vd.empresa_uuid
                        AND d.estado = 'completada'
                    ), 0) AS itbis_devuelto,

                    COALESCE((
                        SELECT SUM(dd.total)
                        FROM devolucion_detalle dd
                        INNER JOIN devoluciones d
                            ON d.id = dd.devolucion_id
                        WHERE dd.venta_detalle_id = vd.id
                        AND dd.empresa_uuid = vd.empresa_uuid
                        AND d.estado = 'completada'
                    ), 0) AS total_devuelto

                FROM venta_detalle vd
                WHERE vd.venta_id = :venta_id
                AND vd.empresa_uuid = :empresa_uuid
                ORDER BY vd.created_at, vd.id
                FOR UPDATE
            """),
            {
                "venta_id": venta_id,
                "empresa_uuid": empresa_uuid
            }
        )

        detalles_originales = [
            dict(d)
            for d in detalles_resultado.mappings().all()
        ]

        por_id = {
            str(d["id"]): d
            for d in detalles_originales
        }

        for detalle_id in solicitudes:
            if str(detalle_id) not in por_id:
                raise HTTPException(
                    status_code=404,
                    detail=f"No existe el detalle de venta {detalle_id}"
                )

        etapa = "Reconstruyendo importes originales"

        importes_originales = reconstruir_importes_originales(
            venta,
            detalles_originales
        )

        importes_por_id = {
            str(d["id"]): d
            for d in importes_originales
        }

        etapa = "Calculando importes de devolución"

        detalles_venta = []

        for detalle_id, cantidad_solicitada in solicitudes.items():
            detalle = por_id[str(detalle_id)]

            cantidad_disponible = max(
                numero(detalle["cantidad"]) -
                numero(detalle["cantidad_devuelta"]),
                0
            )

            if cantidad_solicitada > cantidad_disponible + 0.000001:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        f"No puedes devolver {cantidad_solicitada} unidades. "
                        f"Solo quedan {cantidad_disponible} disponibles para devolver"
                    )
                )

            detalle_calculo = {
                **importes_por_id[str(detalle_id)],
                "cantidad_devuelta": detalle["cantidad_devuelta"],
                "subtotal_devuelto": detalle["subtotal_devuelto"],
                "itbis_devuelto": detalle["itbis_devuelto"],
                "total_devuelto": detalle["total_devuelto"]
            }

            importe = calcular_importe_devolucion(
                detalle_calculo,
                cantidad_solicitada
            )

            detalles_venta.append({
                "venta_detalle_id": detalle["id"],
                "producto_id": detalle["producto_id"],
                "cantidad": cantidad_solicitada,
                "precio_unitario": numero(detalle["precio_unitario"]),
                "subtotal": importe["subtotal"],
                "itbis": importe["itbis"],
                "total": importe["total"]
            })

        if not detalles_venta:
            raise HTTPException(
                status_code=400,
                detail="No hay cantidades válidas para devolver"
            )

        subtotal_total = redondear(
            sum(d["subtotal"] for d in detalles_venta)
        )

        itbis_total = redondear(
            sum(d["itbis"] for d in detalles_venta)
        )

        total_devolucion = redondear(
            subtotal_total + itbis_total
        )

        if total_devolucion <= 0:
            raise HTTPException(
                status_code=400,
                detail="El monto de la devolución debe ser mayor que cero"
            )

        total_ya_devuelto = redondear(
            sum(numero(d["total_devuelto"]) for d in detalles_originales)
        )

        if (
            total_ya_devuelto + total_devolucion
            > redondear(venta["total"]) + 0.001
        ):
            raise HTTPException(
                status_code=400,
                detail="Las devoluciones acumuladas excederían el importe original reembolsable de la venta"
            )

        etapa = "Calculando cantidades devueltas de la venta"

        cantidad_vendida_resultado = await db.execute(
            text("""
                SELECT
                    COUNT(*) AS lineas,
                    COALESCE(SUM(cantidad), 0) AS cantidad
                FROM venta_detalle
                WHERE venta_id = :venta_id
                AND empresa_uuid = :empresa_uuid
            """),
            {
                "venta_id": venta_id,
                "empresa_uuid": empresa_uuid
            }
        )

        cantidad_venta = numero(
            cantidad_vendida_resultado.mappings().one()["cantidad"]
        )

        cantidades_devueltas_resultado = await db.execute(
            text("""
                SELECT
                    COALESCE(SUM(dd.cantidad), 0) AS cantidad
                FROM devolucion_detalle dd
                INNER JOIN devoluciones d
                    ON d.id = dd.devolucion_id
                WHERE d.venta_id = :venta_id
                AND d.empresa_uuid = :empresa_uuid
                AND d.estado = 'completada'
            """),
            {
                "venta_id": venta_id,
                "empresa_uuid": empresa_uuid
            }
        )

        cantidad_ya_devuelta = numero(
            cantidades_devueltas_resultado.mappings().one()["cantidad"]
        )

        cantidad_esta_devolucion = sum(
            d["cantidad"] for d in detalles_venta
        )

        cantidad_devuelta_final = (
            cantidad_ya_devuelta + cantidad_esta_devolucion
        )

        tipo_devolucion = (
            "total"
            if (
                cantidad_venta > 0
                and cantidad_devuelta_final >= cantidad_venta - 0.000001
            )
            else "parcial"
        )

        devolucion_id = uuid.uuid4()

        etapa = "Calculando importe aplicado al saldo del cliente"

        monto_pendiente = max(
            numero(venta["monto_pendiente"]),
            0
        )

        monto_aplicado_saldo = redondear(
            min(total_devolucion, monto_pendiente)
        )

        monto_devuelto_caja = redondear(
            max(total_devolucion - monto_aplicado_saldo, 0)
        )

        caja_id = None
        caja_config_id = None

        caja_recibida = payload.get("caja")

        if caja_recibida:
            try:
                caja_config_id = UUID(str(caja_recibida))
            except (ValueError, TypeError):
                raise HTTPException(
                    status_code=400,
                    detail="El identificador de configuración de caja no es válido"
                )

            caja_config_resultado = await db.execute(
                text("""
                    SELECT id
                    FROM cajas_config
                    WHERE id = :caja_config_id
                    AND empresa_uuid = :empresa_uuid
                """),
                {
                    "caja_config_id": caja_config_id,
                    "empresa_uuid": empresa_uuid
                }
            )

            if not caja_config_resultado.mappings().first():
                raise HTTPException(
                    status_code=403,
                    detail="La configuración de caja no corresponde a la empresa"
                )

        if monto_devuelto_caja > 0:
            etapa = "Verificando caja abierta"

            caja_resultado = await db.execute(
                text("""
                    SELECT id, caja_config_id
                    FROM cajas
                    WHERE usuario_id = :usuario_id
                    AND empresa_uuid = :empresa_uuid
                    AND estado = 'abierta'
                    ORDER BY fecha_apertura DESC
                    LIMIT 1
                    FOR UPDATE
                """),
                {
                    "usuario_id": usuario_id,
                    "empresa_uuid": empresa_uuid
                }
            )

            caja = caja_resultado.mappings().first()

            if not caja:
                raise HTTPException(
                    status_code=400,
                    detail="El usuario no tiene una caja abierta para registrar la devolución"
                )

            caja_id = caja["id"]

            if caja_config_id and caja_config_id != caja["caja_config_id"]:
                raise HTTPException(
                    status_code=400,
                    detail="La configuración de caja enviada no coincide con la caja abierta"
                )

            caja_config_id = caja["caja_config_id"]

        etapa = "Registrando encabezado de devolución"

        sync_cursor = await obtener_siguiente_devoluciones_cursor(
            db,
            empresa_uuid
        )

        await db.execute(
            text("""
                INSERT INTO devoluciones (
                    id,
                    empresa_uuid,
                    venta_id,
                    cliente_id,
                    caja,
                    ncf,
                    ncf_modificado,
                    fecha,
                    tipo,
                    subtotal,
                    itbis,
                    total,
                    motivo,
                    estado,
                    usuario_id,
                    sync_status,
                    sync_cursor
                )
                VALUES (
                    :id,
                    :empresa_uuid,
                    :venta_id,
                    :cliente_id,
                    :caja,
                    NULL,
                    NULL,
                    NOW(),
                    :tipo,
                    :subtotal,
                    :itbis,
                    :total,
                    :motivo,
                    'completada',
                    :usuario_id,
                    'synced',
                    :sync_cursor
                )
            """),
            {
                "id": devolucion_id,
                "empresa_uuid": empresa_uuid,
                "venta_id": venta_id,
                "cliente_id": venta["cliente_id"],
                "caja": caja_config_id,
                "tipo": tipo_devolucion,
                "subtotal": subtotal_total,
                "itbis": itbis_total,
                "total": total_devolucion,
                "motivo": motivo or None,
                "usuario_id": usuario_id,
                "sync_cursor": sync_cursor
            }
        )

        detalles_creados = 0

        for detalle in detalles_venta:
            etapa = (
                f"Registrando detalle e inventario del producto "
                f"{detalle['producto_id']}"
            )

            detalle_devolucion_id = uuid.uuid4()

            detalle_cursor = (
                await obtener_siguiente_devolucion_detalle_cursor(
                    db,
                    empresa_uuid
                )
            )

            await db.execute(
                text("""
                    INSERT INTO devolucion_detalle (
                        id,
                        empresa_uuid,
                        devolucion_id,
                        venta_detalle_id,
                        producto_id,
                        cantidad,
                        precio_unitario,
                        subtotal,
                        itbis,
                        total,
                        sync_status,
                        sync_cursor
                    )
                    VALUES (
                        :id,
                        :empresa_uuid,
                        :devolucion_id,
                        :venta_detalle_id,
                        :producto_id,
                        :cantidad,
                        :precio_unitario,
                        :subtotal,
                        :itbis,
                        :total,
                        'synced',
                        :sync_cursor
                    )
                """),
                {
                    "id": detalle_devolucion_id,
                    "empresa_uuid": empresa_uuid,
                    "devolucion_id": devolucion_id,
                    "venta_detalle_id": detalle["venta_detalle_id"],
                    "producto_id": detalle["producto_id"],
                    "cantidad": detalle["cantidad"],
                    "precio_unitario": detalle["precio_unitario"],
                    "subtotal": detalle["subtotal"],
                    "itbis": detalle["itbis"],
                    "total": detalle["total"],
                    "sync_cursor": detalle_cursor
                }
            )

            detalles_creados += 1

            etapa = "Consultando y bloqueando stock del producto"

            stock_resultado = await db.execute(
                text("""
                    SELECT stock
                    FROM productos
                    WHERE id = :producto_id
                    AND empresa_uuid = :empresa_uuid
                    FOR UPDATE
                """),
                {
                    "producto_id": detalle["producto_id"],
                    "empresa_uuid": empresa_uuid
                }
            )

            producto = stock_resultado.mappings().first()

            if not producto:
                raise HTTPException(
                    status_code=404,
                    detail=f"No existe el producto {detalle['producto_id']}"
                )

            cantidad_devuelta = Decimal(str(detalle["cantidad"]))

            stock_antes = Decimal(str(producto["stock"] or 0))
            stock_despues = stock_antes + cantidad_devuelta

            etapa = "Actualizando inventario"

            await db.execute(
                text("""
                    UPDATE productos
                    SET
                        stock = :stock,
                        updated_at = NOW()
                    WHERE id = :producto_id
                    AND empresa_uuid = :empresa_uuid
                """),
                {
                    "stock": stock_despues,
                    "producto_id": detalle["producto_id"],
                    "empresa_uuid": empresa_uuid
                }
            )

            movimiento_id = uuid.uuid4()
            operacion_id = uuid.uuid4()

            etapa = "Generando cursor de historial de inventario"

            resultado_cursor = await db.execute(
                text("""
                    INSERT INTO empresa_sync_counters (
                        empresa_uuid,
                        historial_stock_cursor
                    )
                    VALUES (
                        :empresa_uuid,
                        1
                    )
                    ON CONFLICT (empresa_uuid)
                    DO UPDATE SET
                        historial_stock_cursor =
                            empresa_sync_counters.historial_stock_cursor + 1
                    RETURNING historial_stock_cursor
                """),
                {
                    "empresa_uuid": empresa_uuid
                }
            )

            historial_cursor = resultado_cursor.scalar_one()

            etapa = "Registrando historial de inventario"

            await db.execute(
                text("""
                    INSERT INTO historial_stock (
                        movimiento_id,
                        operacion_id,
                        empresa_uuid,
                        producto_id,
                        tipo_movimiento,
                        cantidad,
                        stock_antes,
                        stock_despues,
                        referencia,
                        usuario_id,
                        sync_cursor
                    )
                    VALUES (
                        :movimiento_id,
                        :operacion_id,
                        :empresa_uuid,
                        :producto_id,
                        'entrada',
                        :cantidad,
                        :stock_antes,
                        :stock_despues,
                        :referencia,
                        :usuario_id,
                        :sync_cursor
                    )
                """),
                {
                    "movimiento_id": movimiento_id,
                    "operacion_id": operacion_id,
                    "empresa_uuid": empresa_uuid,
                    "producto_id": detalle["producto_id"],
                    "cantidad": cantidad_devuelta,
                    "stock_antes": stock_antes,
                    "stock_despues": stock_despues,
                    "referencia": (
                        f"Devolución #{str(devolucion_id)[-6:]} "
                        f"- Venta #{str(venta_id)[-6:]}"
                    ),
                    "usuario_id": usuario_id,
                    "sync_cursor": historial_cursor
                }
            )

        if monto_aplicado_saldo > 0 and venta["cliente_id"]:
            etapa = "Actualizando balance del cliente"

            await db.execute(
                text("""
                    UPDATE clientes
                    SET
                        balance = GREATEST(
                            COALESCE(balance, 0) - :monto,
                            0
                        ),
                        estado_credito = CASE
                            WHEN GREATEST(
                                COALESCE(balance, 0) - :monto,
                                0
                            ) > 0
                            THEN 'pendiente'
                            ELSE 'al_dia'
                        END,
                        updated_at = NOW()
                    WHERE id = :cliente_id
                    AND empresa_uuid = :empresa_uuid
                """),
                {
                    "monto": monto_aplicado_saldo,
                    "cliente_id": venta["cliente_id"],
                    "empresa_uuid": empresa_uuid
                }
            )

        if monto_devuelto_caja > 0:
            etapa = "Registrando movimiento de caja"

            movimiento_resultado = await db.execute(
                text("""
                    INSERT INTO caja_movimientos (
                        empresa_uuid,
                        caja_id,
                        usuario_id,
                        venta_id,
                        tipo,
                        monto,
                        descripcion,
                        requiere_autorizacion,
                        estado_autorizacion,
                        sync_status
                    )
                    VALUES (
                        :empresa_uuid,
                        :caja_id,
                        :usuario_id,
                        :venta_id,
                        'devolucion',
                        :monto,
                        :descripcion,
                        FALSE,
                        'no_requiere',
                        'synced'
                    )
                    RETURNING id
                """),
                {
                    "empresa_uuid": empresa_uuid,
                    "caja_id": caja_id,
                    "usuario_id": usuario_id,
                    "venta_id": venta_id,
                    "monto": monto_devuelto_caja,
                    "descripcion": (
                        f"Devolución #{str(devolucion_id)[-6:]} "
                        f"- Venta #{str(venta_id)[-6:]}"
                    )
                }
            )

            movimiento_caja = movimiento_resultado.mappings().first()

            if not movimiento_caja:
                raise ValueError(
                    "No se pudo registrar el movimiento de caja"
                )

        etapa = "Confirmando transacción"

        await db.commit()

        print(
            "DEVOLUCIÓN PROCESADA CORRECTAMENTE:",
            {
                "devolucion_id": str(devolucion_id),
                "venta_id": str(venta_id),
                "usuario_id": str(usuario_id),
                "empresa_uuid": str(empresa_uuid),
                "tipo": tipo_devolucion,
                "subtotal": subtotal_total,
                "itbis": itbis_total,
                "total": total_devolucion,
                "monto_aplicado_saldo": monto_aplicado_saldo,
                "monto_devuelto_caja": monto_devuelto_caja,
                "detalles_creados": detalles_creados
            }
        )

        return {
            "ok": True,
            "message": "Devolución creada correctamente",
            "devolucion_id": str(devolucion_id),
            "venta_id": str(venta_id),
            "tipo": tipo_devolucion,
            "subtotal": subtotal_total,
            "itbis": itbis_total,
            "total": total_devolucion,
            "monto_aplicado_saldo": monto_aplicado_saldo,
            "monto_devuelto_caja": monto_devuelto_caja,
            "detalles_creados": detalles_creados
        }

    except HTTPException:
        await db.rollback()
        raise

    except Exception as e:
        await db.rollback()

        print(
            "ERROR CREANDO DEVOLUCIÓN:",
            {
                "etapa": etapa,
                "venta_id": str(venta_id),
                "usuario_id": str(usuario_id) if usuario_id else None,
                "empresa_uuid": str(empresa_uuid) if empresa_uuid else None,
                "error": str(e)
            }
        )

        raise HTTPException(
            status_code=500,
            detail=f"No se pudo crear la devolución durante la etapa: {etapa}"
        )


""" DESCUENTOS """

@app.post("/descuentos")
async def crear_descuento(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)
        empresa_uuid = str(usuario.empresa_uuid)

        datos = await request.json()

        if not isinstance(datos, dict):
            raise ValueError("Los datos del descuento no son válidos")

        nombre = str(datos.get("nombre") or "").strip()
        tipo = datos.get("tipo")
        aplicar_a = datos.get("aplicar_a")

        try:
            valor = Decimal(str(datos.get("valor")))
        except (InvalidOperation, TypeError, ValueError):
            raise ValueError("El valor del descuento no es válido")

        usar_condiciones = bool(datos.get("usar_condiciones", False))
        operador_condiciones = datos.get("operador_condiciones", "AND")
        activo = datos.get("activo") is not False

        usar_producto_beneficiario = bool(
            datos.get("usar_producto_beneficiario", False)
        )

        aplicar_a_todas_unidades_beneficiario = (
            usar_producto_beneficiario
            and bool(datos.get("aplicar_a_todas_unidades_beneficiario", False))
        )

        beneficiario_tipo = (
            datos.get("beneficiario_tipo")
            if usar_producto_beneficiario
            else None
        )

        beneficiario_valor = (
            datos.get("beneficiario_valor")
            if usar_producto_beneficiario
            else None
        )

        se_repite = bool(datos.get("se_repite", False))

        productos = datos.get("productos") or []
        clientes = datos.get("clientes") or []
        condiciones = datos.get("condiciones") or []
        dias = datos.get("dias") or []

        if not all(isinstance(x, list) for x in [
            productos, clientes, condiciones, dias
        ]):
            raise ValueError("Las listas del descuento no son válidas")

        def normalizar_uuid(valor_id, etiqueta):
            try:
                return UUID(str(valor_id))
            except (ValueError, TypeError, AttributeError):
                raise ValueError(f"{etiqueta} no es válido")

        def normalizar_fecha(valor_fecha, etiqueta):
            if valor_fecha is None or valor_fecha == "":
                return None

            if not isinstance(valor_fecha, str):
                raise ValueError(f"{etiqueta} debe ser una fecha válida")

            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", valor_fecha):
                raise ValueError(f"{etiqueta} debe ser una fecha válida")

            try:
                return date.fromisoformat(valor_fecha)
            except ValueError:
                raise ValueError(f"{etiqueta} debe ser una fecha válida")

        fecha_inicio = normalizar_fecha(
            datos.get("fecha_inicio"),
            "La fecha de inicio"
        )

        fecha_fin = normalizar_fecha(
            datos.get("fecha_fin"),
            "La fecha de finalización"
        )

        if not nombre:
            raise ValueError("El nombre del descuento es obligatorio")

        if tipo not in {"porcentaje", "monto_fijo"}:
            raise ValueError("El tipo de descuento no es válido")

        if not valor.is_finite() or valor <= 0:
            raise ValueError("El valor debe ser mayor que cero")

        if tipo == "porcentaje" and valor > 100:
            raise ValueError("El porcentaje no puede ser mayor que 100")

        if aplicar_a not in {"venta", "productos"}:
            raise ValueError("Debe indicar dónde aplicar el descuento")

        if aplicar_a == "productos" and not productos:
            raise ValueError("Seleccione al menos un producto")

        if operador_condiciones not in {"AND", "OR"}:
            raise ValueError("El operador de condiciones no es válido")

        if fecha_inicio and fecha_fin and fecha_fin < fecha_inicio:
            raise ValueError(
                "La fecha de finalización no puede ser anterior a la fecha de inicio"
            )

        if usar_condiciones and not condiciones:
            raise ValueError(
                "Agregue al menos una condición o desactive las condiciones"
            )

        if usar_producto_beneficiario:
            if beneficiario_tipo not in {"menor_precio", "mayor_precio"}:
                raise ValueError("El producto beneficiario no es válido")

            if beneficiario_valor is not None:
                try:
                    beneficiario_valor = Decimal(str(beneficiario_valor))
                except (InvalidOperation, TypeError, ValueError):
                    raise ValueError(
                        "El valor del producto beneficiario no es válido"
                    )

                if not beneficiario_valor.is_finite() or beneficiario_valor < 0:
                    raise ValueError(
                        "El valor del producto beneficiario no es válido"
                    )

        producto_ids = []

        for item in productos:
            if not isinstance(item, dict):
                raise ValueError("Un producto seleccionado no es válido")

            producto_ids.append(
                normalizar_uuid(
                    item.get("producto_id"),
                    "Un producto"
                )
            )

        cliente_ids = []

        for item in clientes:
            if not isinstance(item, dict):
                raise ValueError("Un cliente seleccionado no es válido")

            cliente_ids.append(
                normalizar_uuid(
                    item.get("cliente_id"),
                    "Un cliente"
                )
            )

        if len(set(producto_ids)) != len(producto_ids):
            raise ValueError("No se permiten productos duplicados")

        if len(set(cliente_ids)) != len(cliente_ids):
            raise ValueError("No se permiten clientes duplicados")

        dias_unicos = []

        for item in dias:
            dia = item.get("dia") if isinstance(item, dict) else item

            try:
                dia = int(dia)
            except (TypeError, ValueError):
                raise ValueError("Los días seleccionados no son válidos")

            if dia < 0 or dia > 6:
                raise ValueError("Los días seleccionados no son válidos")

            if dia in dias_unicos:
                raise ValueError("No se permiten días duplicados")

            dias_unicos.append(dia)

        tipos_condicion = {
            "cantidad",
            "cantidad_productos_diferentes",
            "importe",
            "cliente",
            "forma_pago",
            "dia_semana",
            "horario"
        }

        operadores_validos = {
            "minimo",
            "maximo",
            "exacto",
            "rango",
            "igual"
        }

        condiciones_normalizadas = []

        for condicion in condiciones:
            if not isinstance(condicion, dict):
                raise ValueError("Una condición no es válida")

            condicion = dict(condicion)

            if condicion.get("tipo") not in tipos_condicion:
                raise ValueError("Una condición no es válida")

            if condicion.get("operador") not in operadores_validos:
                raise ValueError("El operador de una condición no es válido")

            condicion["producto_id"] = (
                normalizar_uuid(
                    condicion["producto_id"],
                    "El producto de la condición"
                )
                if condicion.get("producto_id")
                else None
            )

            condicion["cliente_id"] = (
                normalizar_uuid(
                    condicion["cliente_id"],
                    "El cliente de la condición"
                )
                if condicion.get("cliente_id")
                else None
            )

            condicion["metodo_pago_id"] = (
                normalizar_uuid(
                    condicion["metodo_pago_id"],
                    "La forma de pago"
                )
                if condicion.get("metodo_pago_id")
                else None
            )

            if condicion["tipo"] in {
                "cantidad",
                "cantidad_productos_diferentes",
                "importe"
            }:
                try:
                    valor_condicion = Decimal(
                        str(condicion.get("valor_numero"))
                    )
                except (InvalidOperation, TypeError, ValueError):
                    raise ValueError(
                        "El valor numérico de una condición no es válido"
                    )

                if not valor_condicion.is_finite() or valor_condicion < 0:
                    raise ValueError(
                        "El valor numérico de una condición no es válido"
                    )

                condicion["valor_numero"] = valor_condicion

                if condicion["operador"] == "rango":
                    try:
                        segundo_valor = Decimal(
                            str(condicion.get("valor_numero_2"))
                        )
                    except (InvalidOperation, TypeError, ValueError):
                        raise ValueError(
                            "El rango de una condición no es válido"
                        )

                    if (
                        not segundo_valor.is_finite()
                        or segundo_valor < valor_condicion
                    ):
                        raise ValueError(
                            "El rango de una condición no es válido"
                        )

                    condicion["valor_numero_2"] = segundo_valor

            if condicion["tipo"] == "cliente" and not condicion["cliente_id"]:
                raise ValueError("Seleccione el cliente de la condición")

            if (
                condicion["tipo"] == "forma_pago"
                and not condicion["metodo_pago_id"]
            ):
                raise ValueError(
                    "Seleccione la forma de pago de la condición"
                )

            if condicion["tipo"] == "horario":
                if (
                    not re.fullmatch(
                        r"([01]\d|2[0-3]):[0-5]\d",
                        condicion.get("valor_texto") or ""
                    )
                    or not re.fullmatch(
                        r"([01]\d|2[0-3]):[0-5]\d",
                        condicion.get("valor_texto_2") or ""
                    )
                ):
                    raise ValueError(
                        "El horario de una condición no es válido"
                    )

            condiciones_normalizadas.append(condicion)

        if (
            usar_condiciones
            and any(
                c["tipo"] == "dia_semana"
                for c in condiciones_normalizadas
            )
            and not dias_unicos
        ):
            raise ValueError(
                "Seleccione al menos un día para la condición"
            )

        async def validar_referencias_empresa(
            tabla,
            ids,
            etiqueta,
            tiene_borrado=True
        ):
            if not ids:
                return

            condicion_borrado = (
                "AND deleted_at IS NULL"
                if tiene_borrado
                else "AND activo = TRUE"
            )

            resultado = await db.execute(
                text(f"""
                    SELECT id::text
                    FROM {tabla}
                    WHERE empresa_uuid = :empresa_uuid
                      AND id::text = ANY(:ids)
                      {condicion_borrado}
                """),
                {
                    "empresa_uuid": empresa_uuid,
                    "ids": [str(x) for x in set(ids)]
                }
            )

            encontrados = {
                row[0]
                for row in resultado.fetchall()
            }

            if len(encontrados) != len(set(str(x) for x in ids)):
                raise ValueError(
                    f"Una referencia de {etiqueta} no pertenece a la empresa activa"
                )

        productos_referencia = list(producto_ids)
        clientes_referencia = list(cliente_ids)
        metodos_pago_referencia = []

        for condicion in condiciones_normalizadas:
            if condicion["producto_id"]:
                productos_referencia.append(condicion["producto_id"])

            if condicion["cliente_id"]:
                clientes_referencia.append(condicion["cliente_id"])

            if condicion["metodo_pago_id"]:
                metodos_pago_referencia.append(condicion["metodo_pago_id"])

        await validar_referencias_empresa(
            "productos",
            productos_referencia,
            "productos"
        )

        await validar_referencias_empresa(
            "clientes",
            clientes_referencia,
            "clientes"
        )

        await validar_referencias_empresa(
            "metodos_pago",
            metodos_pago_referencia,
            "formas de pago",
            False
        )

        descuento_id = uuid.uuid4()

        descuento_cursor = await obtener_siguiente_descuentos_cursor(
            db,
            empresa_uuid
        )

        descuento = Descuento(
            id=descuento_id,
            empresa_uuid=empresa_uuid,
            nombre=nombre,
            tipo=tipo,
            valor=valor,
            aplicar_a=aplicar_a,
            usar_condiciones=usar_condiciones,
            operador_condiciones=operador_condiciones,
            fecha_inicio=fecha_inicio,
            fecha_fin=fecha_fin,
            activo=activo,
            usar_producto_beneficiario=usar_producto_beneficiario,
            aplicar_a_todas_unidades_beneficiario=(
                aplicar_a_todas_unidades_beneficiario
            ),
            beneficiario_tipo=beneficiario_tipo,
            beneficiario_valor=beneficiario_valor,
            se_repite=se_repite,
            sync_status="synced",
            version=1,
            sync_cursor=descuento_cursor
        )

        db.add(descuento)
        await db.flush()

        productos_creados = []
        clientes_creados = []
        condiciones_creadas = []
        dias_creados = []

        for producto_id in producto_ids:
            producto_cursor = (
                await obtener_siguiente_descuento_productos_cursor(
                    db,
                    empresa_uuid
                )
            )

            producto = DescuentoProducto(
                id=uuid.uuid4(),
                empresa_uuid=empresa_uuid,
                descuento_id=descuento_id,
                producto_id=producto_id,
                sync_status="synced",
                version=1,
                sync_cursor=producto_cursor
            )

            db.add(producto)

            productos_creados.append(producto)

        for cliente_id in cliente_ids:
            cliente_cursor = (
                await obtener_siguiente_descuento_clientes_cursor(
                    db,
                    empresa_uuid
                )
            )

            cliente = DescuentoCliente(
                id=uuid.uuid4(),
                empresa_uuid=empresa_uuid,
                descuento_id=descuento_id,
                cliente_id=cliente_id,
                sync_status="synced",
                version=1,
                sync_cursor=cliente_cursor
            )

            db.add(cliente)

            clientes_creados.append(cliente)

        for condicion in condiciones_normalizadas:
            condicion_cursor = (
                await obtener_siguiente_descuento_condiciones_cursor(
                    db,
                    empresa_uuid
                )
            )

            condicion_creada = DescuentoCondicion(
                id=uuid.uuid4(),
                empresa_uuid=empresa_uuid,
                descuento_id=descuento_id,
                tipo=condicion["tipo"],
                operador=condicion["operador"],
                valor_numero=condicion.get("valor_numero"),
                valor_numero_2=condicion.get("valor_numero_2"),
                valor_texto=condicion.get("valor_texto"),
                valor_texto_2=condicion.get("valor_texto_2"),
                producto_id=condicion.get("producto_id"),
                cliente_id=condicion.get("cliente_id"),
                metodo_pago_id=condicion.get("metodo_pago_id"),
                sync_status="synced",
                version=1,
                sync_cursor=condicion_cursor
            )

            db.add(condicion_creada)

            condiciones_creadas.append(condicion_creada)

        for dia in dias_unicos:
            dia_cursor = await obtener_siguiente_descuento_dias_cursor(
                db,
                empresa_uuid
            )

            dia_creado = DescuentoDia(
                id=uuid.uuid4(),
                empresa_uuid=empresa_uuid,
                descuento_id=descuento_id,
                dia=dia,
                sync_status="synced",
                version=1,
                sync_cursor=dia_cursor
            )

            db.add(dia_creado)

            dias_creados.append(dia_creado)

        await db.flush()
        await db.commit()

        logger.info(
            "DESCUENTO CREADO CORRECTAMENTE: %s",
            {
                "id": str(descuento_id),
                "empresa_uuid": empresa_uuid,
                "productos": len(productos_creados),
                "clientes": len(clientes_creados),
                "condiciones": len(condiciones_creadas),
                "dias": len(dias_creados),
                "sync_cursor": descuento_cursor
            }
        )

        return {
            "ok": True,
            "message": "Descuento creado correctamente",
            "data": {
                "id": str(descuento_id),
                "empresa_uuid": empresa_uuid,
                "nombre": nombre,
                "tipo": tipo,
                "valor": str(valor),
                "aplicar_a": aplicar_a,
                "usar_condiciones": usar_condiciones,
                "operador_condiciones": operador_condiciones,
                "fecha_inicio": (
                    fecha_inicio.isoformat()
                    if fecha_inicio
                    else None
                ),
                "fecha_fin": (
                    fecha_fin.isoformat()
                    if fecha_fin
                    else None
                ),
                "activo": activo,
                "usar_producto_beneficiario": usar_producto_beneficiario,
                "aplicar_a_todas_unidades_beneficiario": (
                    aplicar_a_todas_unidades_beneficiario
                ),
                "beneficiario_tipo": beneficiario_tipo,
                "beneficiario_valor": (
                    str(beneficiario_valor)
                    if beneficiario_valor is not None
                    else None
                ),
                "se_repite": se_repite,
                "sync_status": "synced",
                "sync_cursor": descuento_cursor,
                "productos": [
                    {
                        "id": str(item.id),
                        "producto_id": str(item.producto_id),
                        "sync_cursor": item.sync_cursor
                    }
                    for item in productos_creados
                ],
                "clientes": [
                    {
                        "id": str(item.id),
                        "cliente_id": str(item.cliente_id),
                        "sync_cursor": item.sync_cursor
                    }
                    for item in clientes_creados
                ],
                "condiciones": [
                    {
                        "id": str(item.id),
                        "tipo": item.tipo,
                        "operador": item.operador,
                        "valor_numero": (
                            str(item.valor_numero)
                            if item.valor_numero is not None
                            else None
                        ),
                        "valor_numero_2": (
                            str(item.valor_numero_2)
                            if item.valor_numero_2 is not None
                            else None
                        ),
                        "valor_texto": item.valor_texto,
                        "valor_texto_2": item.valor_texto_2,
                        "producto_id": (
                            str(item.producto_id)
                            if item.producto_id
                            else None
                        ),
                        "cliente_id": (
                            str(item.cliente_id)
                            if item.cliente_id
                            else None
                        ),
                        "metodo_pago_id": (
                            str(item.metodo_pago_id)
                            if item.metodo_pago_id
                            else None
                        ),
                        "sync_cursor": item.sync_cursor
                    }
                    for item in condiciones_creadas
                ],
                "dias": [
                    {
                        "id": str(item.id),
                        "dia": item.dia,
                        "sync_cursor": item.sync_cursor
                    }
                    for item in dias_creados
                ]
            }
        }

    except HTTPException:
        await db.rollback()
        raise

    except ValueError as error:
        await db.rollback()

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        await db.rollback()

        logger.exception("ERROR CREANDO DESCUENTO")

        raise HTTPException(
            status_code=500,
            detail="Error interno al crear el descuento"
        )
        
""" CAJAS ACTUAL """

@app.get("/cajas/actual")
async def obtener_caja_actual(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid
        usuario_id = usuario.id

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        q = await db.execute(
            select(Caja)
            .where(
                Caja.usuario_id == usuario_id,
                Caja.empresa_uuid == empresa_uuid,
                Caja.estado == "abierta"
            )
            .order_by(Caja.fecha_apertura.desc())
            .limit(1)
        )

        caja = q.scalar_one_or_none()

        if not caja:
            return {
                "ok": True,
                "data": None
            }

        q_config = await db.execute(
            select(CajaConfig).where(
                CajaConfig.id == caja.caja_config_id,
                CajaConfig.empresa_uuid == empresa_uuid
            )
        )

        caja_config = q_config.scalar_one_or_none()

        q_usuario = await db.execute(
            select(User).where(
                User.id == caja.usuario_id,
                User.empresa_uuid == empresa_uuid
            )
        )

        usuario_caja = q_usuario.scalar_one_or_none()

        if not caja_config or not usuario_caja:
            raise HTTPException(
                status_code=404,
                detail="No se encontró la configuración de la caja o el usuario"
            )

        q_movimientos = await db.execute(
            select(
                CajaMovimiento.tipo,
                func.coalesce(func.sum(CajaMovimiento.monto), 0)
            )
            .where(
                CajaMovimiento.caja_id == caja.id,
                CajaMovimiento.empresa_uuid == empresa_uuid,
                CajaMovimiento.estado_autorizacion.in_([
                    "no_requiere",
                    "aprobado"
                ])
            )
            .group_by(CajaMovimiento.tipo)
        )

        totales = {
            tipo: Decimal(str(monto or 0))
            for tipo, monto in q_movimientos.all()
        }

        total_ventas = totales.get("venta", Decimal("0"))
        total_ingresos = totales.get("ingreso", Decimal("0"))
        total_devoluciones = totales.get("devolucion", Decimal("0"))
        total_egresos = totales.get("egreso", Decimal("0"))

        monto_inicial = Decimal(str(caja.monto_inicial or 0))

        monto_esperado = (
            monto_inicial
            + total_ventas
            + total_ingresos
            - total_devoluciones
            - total_egresos
        )

        return {
            "ok": True,
            "data": {
                "id": str(caja.id),
                "usuario_id": str(caja.usuario_id),
                "caja_config_id": str(caja.caja_config_id),
                "monto_inicial": float(monto_inicial),
                "fecha_apertura": caja.fecha_apertura,
                "fecha_cierre": caja.fecha_cierre,
                "estado": caja.estado,

                "caja_nombre": caja_config.nombre,
                "caja_activa": caja_config.activa,
                "usuario_nombre": usuario_caja.nombre,

                "total_ventas": float(total_ventas),
                "total_ingresos": float(total_ingresos),
                "total_devoluciones": float(total_devoluciones),
                "total_egresos": float(total_egresos),

                "monto_esperado": float(monto_esperado)
            }
        }

    except HTTPException:
        raise

    except Exception as e:
        print("ERROR OBTENIENDO CAJA ACTUAL:", str(e))

        raise HTTPException(
            status_code=500,
            detail="Error interno al obtener la caja actual"
        )
  

@app.get("/cajas/cargar")
async def cargar_cajas(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        resultado = await db.execute(
            text("""
                SELECT
                    cc.id,
                    cc.nombre,
                    cc.activa,
                    cc.version,

                    ca.id AS caja_abierta_id,
                    ca.usuario_id AS usuario_asignado_id,
                    u.nombre AS usuario_asignado,

                    COALESCE(
                        pendientes.movimientos_pendientes_autorizacion,
                        0
                    ) AS movimientos_pendientes_autorizacion,

                    (
                        COALESCE(
                            pendientes.movimientos_pendientes_autorizacion,
                            0
                        ) > 0
                    ) AS tiene_pendientes_autorizacion,

                    (ca.id IS NOT NULL) AS abierta,

                    uc.id AS ultima_caja_id,

                    uc_cierre.id AS ultima_caja_cerrada_id,
                    uc_cierre.fecha_cierre,
                    uc_cierre.monto_final,
                    uc_cierre.monto_contado,
                    uc_cierre.motivo_cierre

                FROM cajas_config cc

                LEFT JOIN cajas ca
                    ON ca.caja_config_id = cc.id
                    AND ca.empresa_uuid = :empresa_uuid
                    AND ca.estado = 'abierta'

                LEFT JOIN usuarios u
                    ON u.id = ca.usuario_id
                    AND u.empresa_uuid = :empresa_uuid

                LEFT JOIN LATERAL (
                    SELECT
                        COUNT(*) AS movimientos_pendientes_autorizacion

                    FROM caja_movimientos cm

                    WHERE cm.caja_id = ca.id
                        AND cm.empresa_uuid = :empresa_uuid
                        AND cm.estado_autorizacion = 'pendiente'

                ) pendientes ON true

                LEFT JOIN LATERAL (
                    SELECT
                        c.id

                    FROM cajas c

                    WHERE c.caja_config_id = cc.id
                        AND c.empresa_uuid = :empresa_uuid

                    ORDER BY c.fecha_apertura DESC NULLS LAST

                    LIMIT 1

                ) uc ON true

                LEFT JOIN LATERAL (
                    SELECT
                        c.id,
                        c.fecha_cierre,
                        c.monto_final,
                        c.monto_contado,
                        c.motivo_cierre

                    FROM cajas c

                    WHERE c.caja_config_id = cc.id
                        AND c.empresa_uuid = :empresa_uuid
                        AND c.estado = 'cerrada'

                    ORDER BY c.fecha_cierre DESC NULLS LAST

                    LIMIT 1

                ) uc_cierre ON true

                WHERE cc.empresa_uuid = :empresa_uuid
                    AND cc.deleted_at IS NULL

                ORDER BY cc.id ASC
            """),
            {
                "empresa_uuid": empresa_uuid
            }
        )

        cajas = [
            dict(row)
            for row in resultado.mappings().all()
        ]

        return {
            "ok": True,
            "data": cajas
        }

    except HTTPException:
        raise

    except Exception as e:
        print("ERROR CARGANDO CAJAS:", str(e))

        raise HTTPException(
            status_code=500,
            detail="Error interno al cargar las cajas"
        )

 
""" CAJAS CONFIGURACIONES """


@app.get("/cajas/historial")
async def obtener_historial_cajas(
    request: Request,
    busqueda: str = "",
    estado: str = "Todos",
    ordenar: str = "reciente",
    caja_config_id: UUID | None = None,
    pagina: int = Query(1, ge=1),
    por_pagina: int = Query(10, ge=1, le=100),
    db: AsyncSession = Depends(get_db)
):
    try:
        # =========================
        # AUTENTICACIÓN
        # =========================

        usuario = await obtener_usuario_web_autenticado(
            request,
            db
        )

        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        pagina = max(1, pagina)
        por_pagina = max(1, min(por_pagina, 100))

        # =========================
        # FILTROS
        # =========================

        condiciones = [
            "c.empresa_uuid = :empresa_uuid"
        ]

        params = {
            "empresa_uuid": empresa_uuid
        }

        if busqueda.strip():
            termino = busqueda.strip().lstrip("#").strip()

            condiciones.append("""
                (
                    cc.nombre ILIKE :busqueda
                    OR u.nombre ILIKE :busqueda
                    OR CAST(c.id AS TEXT) ILIKE :busqueda
                    OR CAST(c.numero_sesion AS TEXT) ILIKE :busqueda
                )
            """)

            params["busqueda"] = f"%{termino}%"

        if estado and estado.lower() != "todos":
            condiciones.append(
                "LOWER(c.estado) = :estado"
            )

            params["estado"] = estado.lower()

        if caja_config_id:
            condiciones.append(
                "c.caja_config_id = :caja_config_id"
            )

            params["caja_config_id"] = caja_config_id

        where_sql = " AND ".join(condiciones)

        # =========================
        # ORDENAMIENTO
        # =========================

        ordenamientos = {
            "reciente": """
                c.fecha_apertura DESC NULLS LAST,
                c.id DESC
            """,

            "antiguo": """
                c.fecha_apertura ASC NULLS LAST,
                c.id ASC
            """
        }

        order_by = ordenamientos.get(
            ordenar,
            ordenamientos["reciente"]
        )

        # =========================
        # TOTAL DE REGISTROS
        # =========================

        count_query = text(f"""
            SELECT COUNT(DISTINCT c.id)

            FROM cajas c

            LEFT JOIN cajas_config cc
                ON cc.id = c.caja_config_id
                AND cc.empresa_uuid = :empresa_uuid

            LEFT JOIN usuarios u
                ON u.id = c.usuario_id
                AND u.empresa_uuid = :empresa_uuid

            WHERE {where_sql}
        """)

        resultado_total = await db.execute(
            count_query,
            params
        )

        total = int(
            resultado_total.scalar_one() or 0
        )

        total_paginas = max(
            1,
            (total + por_pagina - 1) // por_pagina
        )

        pagina = min(
            pagina,
            total_paginas
        )

        # =========================
        # CONSULTA OPTIMIZADA
        # =========================

        data_query = text(f"""

            WITH cajas_pagina AS (

                SELECT
                    c.id,
                    c.empresa_uuid,
                    c.caja_config_id,
                    c.usuario_id,
                    c.cerrada_por,

                    c.numero_sesion,
                    c.estado,

                    c.fecha_apertura,
                    c.fecha_cierre,

                    c.monto_inicial,
                    c.monto_final,
                    c.monto_contado,

                    c.tipo_cierre,
                    c.motivo_cierre,

                    cc.nombre AS caja_nombre,

                    u.nombre AS usuario_nombre,

                    uc.nombre AS cerrada_por_nombre

                FROM cajas c

                LEFT JOIN cajas_config cc
                    ON cc.id = c.caja_config_id
                    AND cc.empresa_uuid = :empresa_uuid

                LEFT JOIN usuarios u
                    ON u.id = c.usuario_id
                    AND u.empresa_uuid = :empresa_uuid

                LEFT JOIN usuarios uc
                    ON uc.id = c.cerrada_por
                    AND uc.empresa_uuid = :empresa_uuid

                WHERE {where_sql}

                ORDER BY {order_by}

                LIMIT :limite
                OFFSET :offset
            ),

            -- =========================
            -- PAGOS DE LAS SESIONES
            -- =========================

            pagos_turno AS (

                SELECT
                    cp.id AS caja_id,

                    p.venta_id,
                    p.metodo_pago_id,

                    mp.nombre AS metodo_pago,

                    p.monto

                FROM cajas_pagina cp

                INNER JOIN pagos p
                    ON p.empresa_uuid = cp.empresa_uuid
                    AND p.estado = 'aprobado'
                    AND p.deleted_at IS NULL

                INNER JOIN ventas v
                    ON v.id = p.venta_id
                    AND v.empresa_uuid = cp.empresa_uuid
                    AND v.deleted_at IS NULL

                INNER JOIN metodos_pago mp
                    ON mp.id = p.metodo_pago_id
                    AND mp.empresa_uuid = cp.empresa_uuid

                WHERE
                    LOWER(COALESCE(v.estado, '')) NOT IN (
                        'anulada',
                        'anulado'
                    )

                    AND COALESCE(
                        p.fecha,
                        p.created_at
                    ) >= cp.fecha_apertura

                    AND COALESCE(
                        p.fecha,
                        p.created_at
                    ) <= COALESCE(
                        cp.fecha_cierre,
                        NOW()
                    )

                    AND (
                        p.abono_global_id IS NULL

                        OR EXISTS (
                            SELECT 1
                            FROM abonos_clientes ac

                            WHERE ac.id = p.abono_global_id
                                AND ac.caja_id = cp.id
                        )
                    )
            ),

            -- =========================
            -- TOTALES DE PAGOS
            -- =========================

            pagos_totales AS (

                SELECT
                    caja_id,

                    COALESCE(
                        SUM(monto),
                        0
                    ) AS total_cobrado,

                    COUNT(
                        DISTINCT venta_id
                    ) AS cantidad_ventas,

                    COALESCE(
                        SUM(monto) FILTER (
                            WHERE LOWER(TRIM(metodo_pago)) = 'efectivo'
                        ),
                        0
                    ) AS total_efectivo

                FROM pagos_turno

                GROUP BY caja_id
            ),

            -- =========================
            -- AGRUPAR MÉTODOS DE PAGO
            -- =========================

            pagos_metodos AS (

                SELECT
                    caja_id,
                    metodo_pago_id,
                    metodo_pago,

                    SUM(monto) AS total

                FROM pagos_turno

                GROUP BY
                    caja_id,
                    metodo_pago_id,
                    metodo_pago
            ),

            resumen_metodos AS (

                SELECT
                    caja_id,

                    COALESCE(
                        JSONB_AGG(
                            JSONB_BUILD_OBJECT(
                                'metodo_pago_id', metodo_pago_id,
                                'metodo_pago', metodo_pago,
                                'total', total
                            )
                            ORDER BY metodo_pago
                        ),
                        '[]'::jsonb
                    ) AS resumen_metodos_pago

                FROM pagos_metodos

                GROUP BY caja_id
            ),

            -- =========================
            -- MOVIMIENTOS DE CAJA
            -- =========================

            movimientos_resumen AS (

                SELECT
                    cp.id AS caja_id,

                    COUNT(cm.id) AS total_movimientos,

                    COUNT(cm.id) FILTER (
                        WHERE cm.estado_autorizacion = 'pendiente'
                    ) AS movimientos_pendientes_autorizacion,

                    COALESCE(
                        SUM(cm.monto) FILTER (
                            WHERE cm.tipo = 'ingreso'

                                AND cm.venta_id IS NULL

                                AND cm.estado_autorizacion IN (
                                    'no_requiere',
                                    'aprobado'
                                )

                                AND COALESCE(cm.descripcion, '')
                                    NOT ILIKE 'Abono venta%'

                                AND COALESCE(cm.descripcion, '')
                                    NOT ILIKE 'Abono global%'
                        ),
                        0
                    ) AS ingresos_efectivo_manuales,

                    COALESCE(
                        SUM(cm.monto) FILTER (
                            WHERE cm.tipo = 'egreso'

                                AND cm.estado_autorizacion IN (
                                    'no_requiere',
                                    'aprobado'
                                )
                        ),
                        0
                    ) AS total_egresos,

                    COALESCE(
                        SUM(cm.monto) FILTER (
                            WHERE cm.tipo = 'devolucion'

                                AND cm.estado_autorizacion IN (
                                    'no_requiere',
                                    'aprobado'
                                )

                                AND (
                                    cm.venta_id IS NULL

                                    OR EXISTS (
                                        SELECT 1

                                        FROM ventas v

                                        WHERE v.id = cm.venta_id

                                            AND v.empresa_uuid = cp.empresa_uuid

                                            AND LOWER(
                                                COALESCE(v.estado, '')
                                            ) NOT IN (
                                                'anulada',
                                                'anulado'
                                            )
                                    )
                                )
                        ),
                        0
                    ) AS total_devoluciones

                FROM cajas_pagina cp

                LEFT JOIN caja_movimientos cm
                    ON cm.caja_id = cp.id
                    AND cm.empresa_uuid = cp.empresa_uuid

                GROUP BY cp.id
            )

            -- =========================
            -- RESULTADO FINAL
            -- =========================

            SELECT

                cp.id,
                cp.estado,
                cp.numero_sesion,

                cp.fecha_apertura,
                cp.fecha_cierre,

                cp.monto_inicial,
                cp.monto_final,
                cp.monto_contado,

                cp.tipo_cierre,
                cp.motivo_cierre,

                cp.caja_config_id,
                cp.usuario_id,
                cp.cerrada_por,

                cp.caja_nombre,
                cp.usuario_nombre,
                cp.cerrada_por_nombre,

                COALESCE(
                    pt.total_cobrado,
                    0
                ) AS total_vendido,

                COALESCE(
                    pt.total_cobrado,
                    0
                ) AS total_cobrado,

                COALESCE(
                    pt.cantidad_ventas,
                    0
                ) AS cantidad_ventas,

                COALESCE(
                    pt.total_efectivo,
                    0
                ) AS total_efectivo,

                COALESCE(
                    rm.resumen_metodos_pago,
                    '[]'::jsonb
                ) AS resumen_metodos_pago,

                COALESCE(
                    mr.total_movimientos,
                    0
                ) AS total_movimientos,

                COALESCE(
                    mr.movimientos_pendientes_autorizacion,
                    0
                ) AS movimientos_pendientes_autorizacion,

                (
                    COALESCE(
                        mr.movimientos_pendientes_autorizacion,
                        0
                    ) > 0
                ) AS tiene_pendientes_autorizacion,

                COALESCE(
                    mr.ingresos_efectivo_manuales,
                    0
                ) AS ingresos_efectivo_manuales,

                COALESCE(
                    mr.total_egresos,
                    0
                ) AS total_egresos,

                COALESCE(
                    mr.total_devoluciones,
                    0
                ) AS total_devoluciones,

                ROUND(
                    (
                        COALESCE(cp.monto_inicial, 0)

                        + COALESCE(pt.total_efectivo, 0)

                        + COALESCE(
                            mr.ingresos_efectivo_manuales,
                            0
                        )

                        - COALESCE(
                            mr.total_egresos,
                            0
                        )

                        - COALESCE(
                            mr.total_devoluciones,
                            0
                        )
                    ),
                    2
                ) AS monto_esperado_efectivo,

                ROUND(
                    (
                        COALESCE(cp.monto_inicial, 0)

                        + COALESCE(pt.total_efectivo, 0)

                        + COALESCE(
                            mr.ingresos_efectivo_manuales,
                            0
                        )

                        - COALESCE(
                            mr.total_egresos,
                            0
                        )

                        - COALESCE(
                            mr.total_devoluciones,
                            0
                        )
                    ),
                    2
                ) AS monto_esperado,

                CASE
                    WHEN cp.monto_contado IS NULL
                    THEN NULL

                    ELSE ROUND(
                        cp.monto_contado - (

                            COALESCE(cp.monto_inicial, 0)

                            + COALESCE(pt.total_efectivo, 0)

                            + COALESCE(
                                mr.ingresos_efectivo_manuales,
                                0
                            )

                            - COALESCE(
                                mr.total_egresos,
                                0
                            )

                            - COALESCE(
                                mr.total_devoluciones,
                                0
                            )

                        ),
                        2
                    )
                END AS diferencia,

                (cp.estado = 'abierta') AS abierta

            FROM cajas_pagina cp

            LEFT JOIN pagos_totales pt
                ON pt.caja_id = cp.id

            LEFT JOIN resumen_metodos rm
                ON rm.caja_id = cp.id

            LEFT JOIN movimientos_resumen mr
                ON mr.caja_id = cp.id

            ORDER BY cp.fecha_apertura DESC NULLS LAST,
                     cp.id DESC

        """)

        params_data = {
            **params,
            "limite": por_pagina,
            "offset": (pagina - 1) * por_pagina
        }

        resultado = await db.execute(
            data_query,
            params_data
        )

        filas = resultado.mappings().all()

        # =========================
        # SERIALIZAR RESULTADOS
        # =========================

        data = []

        for fila in filas:

            data.append({

                "id": str(fila["id"]),

                "numero_sesion": fila["numero_sesion"],

                "estado": fila["estado"],

                "abierta": fila["abierta"],

                # =========================
                # FECHAS
                # =========================

                "fecha_apertura": (
                    fila["fecha_apertura"].isoformat()
                    if fila["fecha_apertura"]
                    else None
                ),

                "fecha_cierre": (
                    fila["fecha_cierre"].isoformat()
                    if fila["fecha_cierre"]
                    else None
                ),

                # =========================
                # MONTOS
                # =========================

                "monto_inicial": float(
                    fila["monto_inicial"] or 0
                ),

                "monto_final": (
                    float(fila["monto_final"])
                    if fila["monto_final"] is not None
                    else None
                ),

                "monto_esperado": float(
                    fila["monto_esperado"] or 0
                ),

                "monto_esperado_efectivo": float(
                    fila["monto_esperado_efectivo"] or 0
                ),

                "monto_contado": (
                    float(fila["monto_contado"])
                    if fila["monto_contado"] is not None
                    else None
                ),

                "diferencia": (
                    float(fila["diferencia"])
                    if fila["diferencia"] is not None
                    else None
                ),

                # =========================
                # VENTAS Y PAGOS
                # =========================

                "total_vendido": float(
                    fila["total_vendido"] or 0
                ),

                "total_cobrado": float(
                    fila["total_cobrado"] or 0
                ),

                "cantidad_ventas": int(
                    fila["cantidad_ventas"] or 0
                ),

                "total_efectivo": float(
                    fila["total_efectivo"] or 0
                ),

                "resumen_metodos_pago": (
                    fila["resumen_metodos_pago"] or []
                ),

                # =========================
                # MOVIMIENTOS
                # =========================

                "total_movimientos": int(
                    fila["total_movimientos"] or 0
                ),

                "movimientos_pendientes_autorizacion": int(
                    fila["movimientos_pendientes_autorizacion"] or 0
                ),

                "tiene_pendientes_autorizacion": bool(
                    fila["tiene_pendientes_autorizacion"]
                ),

                "ingresos_efectivo_manuales": float(
                    fila["ingresos_efectivo_manuales"] or 0
                ),

                "total_ingresos": float(
                    fila["ingresos_efectivo_manuales"] or 0
                ),

                "total_egresos": float(
                    fila["total_egresos"] or 0
                ),

                "total_devoluciones": float(
                    fila["total_devoluciones"] or 0
                ),

                # =========================
                # CIERRE
                # =========================

                "tipo_cierre": fila["tipo_cierre"],

                "motivo_cierre": fila["motivo_cierre"],

                # =========================
                # CAJA
                # =========================

                "caja_config_id": (
                    str(fila["caja_config_id"])
                    if fila["caja_config_id"]
                    else None
                ),

                "caja_nombre": (
                    fila["caja_nombre"]
                    or "Caja no identificada"
                ),

                # =========================
                # CAJERO
                # =========================

                "usuario_id": (
                    str(fila["usuario_id"])
                    if fila["usuario_id"]
                    else None
                ),

                "usuario_nombre": (
                    fila["usuario_nombre"]
                    or "Usuario no identificado"
                ),

                # =========================
                # CERRADA POR
                # =========================

                "cerrada_por_id": (
                    str(fila["cerrada_por"])
                    if fila["cerrada_por"]
                    else None
                ),

                "cerrada_por_nombre": (
                    (
                        fila["cerrada_por_nombre"]
                        or "Usuario no identificado"
                    )
                    if fila["cerrada_por"]
                    else None
                )
            })

        return {
            "ok": True,
            "data": data,
            "total": total,
            "pagina": pagina,
            "porPagina": por_pagina,
            "totalPaginas": total_paginas
        }

    except HTTPException:
        raise

    except Exception:
        logger.exception(
            "ERROR EN HISTORIAL DE CAJAS"
        )

        raise HTTPException(
            status_code=500,
            detail="Error cargando historial de cajas"
        )



@app.get("/cajas/movimientos/cargar")
async def cargar_movimientos_cajas(
    request: Request,
    caja_id: Optional[UUID] = None,
    tipo: str = "Todos",
    estado: str = "Todos",
    ordenar: str = "reciente",
    pagina: int = 1,
    porPagina: int = 10,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        pagina = max(1, pagina)
        porPagina = max(1, min(porPagina, 100))

        # =========================
        # FILTROS
        # =========================

        condiciones = [
            "cm.empresa_uuid = :empresa_uuid"
        ]

        params = {
            "empresa_uuid": empresa_uuid
        }

        if caja_id:
            condiciones.append("cm.caja_id = :caja_id")
            params["caja_id"] = caja_id

        if tipo != "Todos":
            condiciones.append("cm.tipo = :tipo")
            params["tipo"] = tipo

        if estado == "Pendientes":
            condiciones.append(
                "cm.estado_autorizacion = 'pendiente'"
            )

        elif estado == "Aprobados":
            condiciones.append(
                "cm.estado_autorizacion = 'aprobado'"
            )

        elif estado == "Rechazados":
            condiciones.append(
                "cm.estado_autorizacion IN ('rechazada', 'rechazado')"
            )

        where_sql = " AND ".join(condiciones)

        # =========================
        # ORDENAMIENTO
        # =========================

        ordenamientos = {
            "reciente": """
                cm.created_at DESC,
                cm.id DESC
            """,

            "antiguo": """
                cm.created_at ASC,
                cm.id ASC
            """,

            "monto-desc": """
                cm.monto DESC,
                cm.created_at DESC
            """,

            "monto-asc": """
                cm.monto ASC,
                cm.created_at DESC
            """
        }

        order_by = ordenamientos.get(
            ordenar,
            ordenamientos["reciente"]
        )

        # =========================
        # TOTAL
        # =========================

        count_query = text(f"""
            SELECT COUNT(*)
            FROM caja_movimientos cm
            WHERE {where_sql}
        """)

        count_result = await db.execute(
            count_query,
            params
        )

        total = count_result.scalar() or 0

        # =========================
        # PAGINACIÓN
        # =========================

        offset = (pagina - 1) * porPagina

        params["limite"] = porPagina
        params["offset"] = offset

        # =========================
        # MOVIMIENTOS
        # =========================

        data_query = text(f"""
            SELECT
                cm.id,
                cm.tipo,
                cm.monto,
                cm.descripcion,
                cm.created_at,
                cm.venta_id,
                cm.estado_autorizacion,

                c.id AS caja_id,
                cc.nombre AS caja_nombre,

                u.id AS usuario_id,
                u.nombre AS usuario_nombre,

                ua.id AS autorizado_por_id,

                CASE
                    WHEN cm.estado_autorizacion = 'pendiente'
                        THEN 'En espera de autorizacion'

                    WHEN cm.estado_autorizacion IN ('rechazado', 'rechazada')
                        THEN 'Autorizacion rechazada'

                    WHEN ua.nombre IS NULL
                        THEN '-'

                    ELSE ua.nombre
                END AS autorizado_por_nombre

            FROM caja_movimientos cm

            INNER JOIN cajas c
                ON c.id = cm.caja_id
                AND c.empresa_uuid = :empresa_uuid

            INNER JOIN cajas_config cc
                ON cc.id = c.caja_config_id
                AND cc.empresa_uuid = :empresa_uuid

            LEFT JOIN usuarios u
                ON u.id = cm.usuario_id
                AND u.empresa_uuid = :empresa_uuid

            LEFT JOIN usuarios ua
                ON ua.id = cm.autorizado_por
                AND ua.empresa_uuid = :empresa_uuid

            WHERE {where_sql}

            ORDER BY {order_by}

            LIMIT :limite
            OFFSET :offset
        """)

        resultado = await db.execute(
            data_query,
            params
        )

        movimientos = [
            dict(row)
            for row in resultado.mappings().all()
        ]

        return {
            "ok": True,
            "data": movimientos,
            "total": total,
            "pagina": pagina,
            "porPagina": porPagina,
            "totalPaginas": (total + porPagina - 1) // porPagina
        }

    except HTTPException:
        raise

    except Exception as e:
        print("ERROR CARGANDO MOVIMIENTOS DE CAJAS:", str(e))

        raise HTTPException(
            status_code=500,
            detail="Error interno al cargar los movimientos de cajas"
        )



@app.get("/cajas/{caja_id}/detalle")
async def obtener_detalle_caja(
    caja_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        query = text("""
            SELECT
                c.id,
                c.caja_config_id,
                c.usuario_id,
                c.fecha_apertura,
                c.fecha_cierre,
                c.monto_inicial,
                c.monto_final,
                c.monto_contado,
                c.observacion,
                c.estado,
                c.numero_sesion,
                c.tipo_cierre,
                c.motivo_cierre,
                c.cerrada_por,

                cc.nombre AS caja_nombre,

                u.nombre AS usuario_nombre,

                uc.nombre AS cerrada_por_nombre,

                COALESCE(pc.total_cobrado, 0) AS total_ventas,

                COALESCE(pc.total_cobrado, 0) AS total_cobrado,

                COALESCE(pc.cantidad_ventas, 0) AS cantidad_ventas,

                COALESCE(pc.total_efectivo, 0) AS total_efectivo,

                COALESCE(
                    pc.resumen_metodos_pago,
                    '[]'::jsonb
                ) AS resumen_metodos_pago,

                COALESCE(
                    pc.desglose_pagos,
                    '[]'::jsonb
                ) AS desglose_pagos,

                COALESCE(mc.total_movimientos, 0) AS total_movimientos,

                COALESCE(
                    mc.movimientos_pendientes_autorizacion,
                    0
                ) AS movimientos_pendientes_autorizacion,

                COALESCE(
                    mc.ingresos_efectivo_manuales,
                    0
                ) AS ingresos_efectivo_manuales,

                COALESCE(
                    mc.ingresos_efectivo_manuales,
                    0
                ) AS total_ingresos,

                COALESCE(mc.total_egresos, 0) AS total_egresos,

                COALESCE(
                    mc.total_devoluciones,
                    0
                ) AS total_devoluciones,

                ROUND(
                    (
                        COALESCE(c.monto_inicial, 0)
                        + COALESCE(pc.total_efectivo, 0)
                        + COALESCE(mc.ingresos_efectivo_manuales, 0)
                        - COALESCE(mc.total_egresos, 0)
                        - COALESCE(mc.total_devoluciones, 0)
                    ),
                    2
                ) AS monto_esperado_efectivo,

                ROUND(
                    (
                        COALESCE(c.monto_inicial, 0)
                        + COALESCE(pc.total_efectivo, 0)
                        + COALESCE(mc.ingresos_efectivo_manuales, 0)
                        - COALESCE(mc.total_egresos, 0)
                        - COALESCE(mc.total_devoluciones, 0)
                    ),
                    2
                ) AS monto_esperado,

                CASE
                    WHEN c.monto_contado IS NULL THEN NULL
                    ELSE ROUND(
                        c.monto_contado - (
                            COALESCE(c.monto_inicial, 0)
                            + COALESCE(pc.total_efectivo, 0)
                            + COALESCE(mc.ingresos_efectivo_manuales, 0)
                            - COALESCE(mc.total_egresos, 0)
                            - COALESCE(mc.total_devoluciones, 0)
                        ),
                        2
                    )
                END AS diferencia,

                (c.estado = 'abierta') AS abierta

            FROM cajas c

            LEFT JOIN cajas_config cc
                ON cc.id = c.caja_config_id
                AND cc.empresa_uuid = :empresa_uuid

            LEFT JOIN usuarios u
                ON u.id = c.usuario_id
                AND u.empresa_uuid = :empresa_uuid

            LEFT JOIN usuarios uc
                ON uc.id = c.cerrada_por
                AND uc.empresa_uuid = :empresa_uuid

            LEFT JOIN LATERAL (
                WITH pagos_turno AS (
                    SELECT
                        p.venta_id,
                        p.metodo_pago_id,
                        mp.nombre AS metodo_pago,
                        p.monto

                    FROM pagos p

                    INNER JOIN ventas v
                        ON v.id = p.venta_id

                    INNER JOIN metodos_pago mp
                        ON mp.id = p.metodo_pago_id

                    WHERE p.estado = 'aprobado'
                        AND p.deleted_at IS NULL
                        AND v.deleted_at IS NULL

                        AND LOWER(COALESCE(v.estado, '')) NOT IN (
                            'anulada',
                            'anulado'
                        )

                        AND COALESCE(
                            p.fecha,
                            p.created_at
                        ) >= c.fecha_apertura

                        AND COALESCE(
                            p.fecha,
                            p.created_at
                        ) <= COALESCE(c.fecha_cierre, NOW())

                        AND (
                            EXISTS (
                                SELECT 1
                                FROM abonos_clientes ac
                                WHERE ac.id = p.abono_global_id
                                    AND ac.caja_id = c.id
                            )

                            OR (
                                p.abono_global_id IS NULL

                                AND EXISTS (
                                    SELECT 1
                                    FROM caja_movimientos cm
                                    WHERE cm.caja_id = c.id
                                        AND cm.venta_id = p.venta_id
                                        AND cm.tipo = 'venta'
                                        AND cm.estado_autorizacion IN (
                                            'no_requiere',
                                            'aprobado'
                                        )
                                )
                            )
                        )
                ),

                pagos_metodo AS (
                    SELECT
                        metodo_pago_id,
                        metodo_pago,
                        SUM(monto) AS total

                    FROM pagos_turno

                    GROUP BY metodo_pago_id, metodo_pago
                )

                SELECT
                    COALESCE(
                        (SELECT SUM(monto) FROM pagos_turno),
                        0
                    ) AS total_cobrado,

                    (
                        SELECT COUNT(DISTINCT venta_id)
                        FROM pagos_turno
                    ) AS cantidad_ventas,

                    COALESCE(
                        (
                            SELECT SUM(monto)
                            FROM pagos_turno
                            WHERE LOWER(TRIM(metodo_pago)) = 'efectivo'
                        ),
                        0
                    ) AS total_efectivo,

                    COALESCE(
                        (
                            SELECT jsonb_agg(
                                jsonb_build_object(
                                    'metodo_pago_id', metodo_pago_id,
                                    'metodo_pago', metodo_pago,
                                    'total', total
                                )
                                ORDER BY metodo_pago
                            )
                            FROM pagos_metodo
                        ),
                        '[]'::jsonb
                    ) AS resumen_metodos_pago,

                    COALESCE(
                        (
                            SELECT jsonb_agg(
                                jsonb_build_object(
                                    'metodo_pago_id', metodo_pago_id,
                                    'metodo_pago_nombre', metodo_pago,
                                    'monto', total
                                )
                                ORDER BY metodo_pago
                            )
                            FROM pagos_metodo
                        ),
                        '[]'::jsonb
                    ) AS desglose_pagos

            ) pc ON TRUE

            LEFT JOIN LATERAL (
                SELECT
                    COUNT(*) AS total_movimientos,

                    COUNT(*) FILTER (
                        WHERE cm.estado_autorizacion = 'pendiente'
                    ) AS movimientos_pendientes_autorizacion,

                    COALESCE(
                        SUM(cm.monto) FILTER (
                            WHERE cm.tipo = 'ingreso'
                                AND cm.venta_id IS NULL
                                AND cm.estado_autorizacion IN (
                                    'no_requiere',
                                    'aprobado'
                                )
                                AND COALESCE(cm.descripcion, '')
                                    NOT ILIKE 'Abono venta%'
                                AND COALESCE(cm.descripcion, '')
                                    NOT ILIKE 'Abono global%'
                        ),
                        0
                    ) AS ingresos_efectivo_manuales,

                    COALESCE(
                        SUM(cm.monto) FILTER (
                            WHERE cm.tipo = 'egreso'
                                AND cm.estado_autorizacion IN (
                                    'no_requiere',
                                    'aprobado'
                                )
                        ),
                        0
                    ) AS total_egresos,

                    COALESCE(
                        SUM(cm.monto) FILTER (
                            WHERE cm.tipo = 'devolucion'
                                AND cm.estado_autorizacion IN (
                                    'no_requiere',
                                    'aprobado'
                                )
                                AND (
                                    cm.venta_id IS NULL

                                    OR EXISTS (
                                        SELECT 1
                                        FROM ventas v
                                        WHERE v.id = cm.venta_id
                                            AND LOWER(COALESCE(v.estado, ''))
                                                NOT IN ('anulada', 'anulado')
                                    )
                                )
                        ),
                        0
                    ) AS total_devoluciones

                FROM caja_movimientos cm

                WHERE cm.caja_id = c.id

            ) mc ON TRUE

            WHERE c.id = :caja_id
                AND c.empresa_uuid = :empresa_uuid

            LIMIT 1
        """)

        resultado = await db.execute(
            query,
            {
                "caja_id": caja_id,
                "empresa_uuid": empresa_uuid
            }
        )

        fila = resultado.mappings().first()

        if not fila:
            raise HTTPException(
                status_code=404,
                detail="Caja no encontrada"
            )

        return {
            "ok": True,
            "data": dict(fila)
        }

    except HTTPException:
        raise

    except Exception as e:
        logger.exception("ERROR OBTENIENDO DETALLE DE CAJA")

        raise HTTPException(
            status_code=500,
            detail="Error obteniendo el detalle de la caja"
        )

""" Clientes """


@app.get("/clientes/cargar")
async def cargar_clientes(
    request: Request,
    busqueda: str = "",
    estado_credito: str = "",
    balance: str = "",
    actividad: str = "",
    ordenar: str = "nombre",
    pagina: int = 1,
    limite: int = 12,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)
        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        pagina = max(1, pagina)
        limite = max(1, min(limite, 100))
        offset = (pagina - 1) * limite

        condiciones = [
            "c.empresa_uuid = :empresa_uuid",
            "c.deleted_at IS NULL"
        ]

        params = {
            "empresa_uuid": empresa_uuid
        }

        if busqueda.strip():
            condiciones.append("""
                (
                    c.codigo ILIKE :busqueda
                    OR c.nombre ILIKE :busqueda
                    OR c.documento ILIKE :busqueda
                    OR c.telefono ILIKE :busqueda
                )
            """)

            params["busqueda"] = f"%{busqueda.strip()}%"

        estado_credito_sql = """
            CASE
                WHEN c.estado_credito = 'bloqueado'
                    THEN 'bloqueado'
                WHEN c.estado_credito = 'moroso'
                    THEN 'moroso'
                WHEN COALESCE(vp.balance, 0) > 0.01
                    THEN 'con_saldo'
                ELSE 'al_dia'
            END
        """

        if estado_credito:
            condiciones.append(
                f"{estado_credito_sql} = :estado_credito"
            )
            params["estado_credito"] = estado_credito

        if balance == "sin_deuda":
            condiciones.append(
                "COALESCE(vp.balance, 0) <= 0.01"
            )

        elif balance == "con_deuda":
            condiciones.append(
                "COALESCE(vp.balance, 0) > 0.01"
            )

        if actividad == "activos":
            condiciones.append("c.activo = true")

        elif actividad == "inactivos":
            condiciones.append("c.activo = false")

        where_sql = " AND ".join(condiciones)

        ordenamientos = {
            "nombre": "c.nombre ASC",
            "total-desc": "COALESCE(ce.total_comprado, 0) DESC",
            "total-asc": "COALESCE(ce.total_comprado, 0) ASC",
            "fecha-desc": "ce.ultima_compra DESC NULLS LAST",
            "balance-desc": "COALESCE(vp.balance, 0) DESC"
        }

        order_by = ordenamientos.get(
            ordenar,
            ordenamientos["nombre"]
        )

        joins = """
            LEFT JOIN (
                SELECT
                    v.cliente_id,

                    COALESCE(SUM(v.total), 0) AS total_comprado,

                    COUNT(*)::INTEGER AS cantidad_compras,

                    COALESCE(AVG(v.total), 0) AS ticket_promedio,

                    MAX(v.fecha) AS ultima_compra

                FROM ventas v

                WHERE v.empresa_uuid = :empresa_uuid
                    AND v.deleted_at IS NULL
                    AND v.estado <> 'anulada'
                    AND v.cliente_id IS NOT NULL

                GROUP BY v.cliente_id

            ) ce ON ce.cliente_id = c.id

            LEFT JOIN (
                SELECT
                    v.cliente_id,

                    SUM(
                        GREATEST(
                            COALESCE(v.monto_pendiente, 0) -
                            COALESCE(dv.total_devuelto, 0),
                            0
                        )
                    ) AS balance,

                    COUNT(*) FILTER (
                        WHERE GREATEST(
                            COALESCE(v.monto_pendiente, 0) -
                            COALESCE(dv.total_devuelto, 0),
                            0
                        ) > 0.01
                    ) AS cantidad_pendiente

                FROM ventas v

                LEFT JOIN (
                    SELECT
                        venta_id,
                        SUM(total) AS total_devuelto

                    FROM devoluciones

                    WHERE LOWER(estado) = 'completada'

                    GROUP BY venta_id

                ) dv ON dv.venta_id = v.id

                WHERE v.empresa_uuid = :empresa_uuid
                    AND v.estado = 'pendiente'
                    AND v.deleted_at IS NULL
                    AND v.cliente_id IS NOT NULL

                GROUP BY v.cliente_id

            ) vp ON vp.cliente_id = c.id

            LEFT JOIN (
                SELECT
                    v.cliente_id,

                    SUM(d.total) AS total_devuelto

                FROM devoluciones d

                INNER JOIN ventas v
                    ON v.id = d.venta_id

                WHERE LOWER(d.estado) = 'completada'
                    AND v.deleted_at IS NULL
                    AND v.empresa_uuid = :empresa_uuid
                    AND v.cliente_id IS NOT NULL

                GROUP BY v.cliente_id

            ) dc ON dc.cliente_id = c.id
        """

        count_query = text(f"""
            SELECT COUNT(*)::int
            FROM clientes c
            {joins}
            WHERE {where_sql}
        """)

        count_result = await db.execute(
            count_query,
            params
        )

        total = count_result.scalar() or 0

        params["limite"] = limite
        params["offset"] = offset

        data_query = text(f"""
            SELECT
                c.id,
                c.codigo,
                c.nombre,
                c.telefono,
                c.email,
                c.direccion,
                c.ciudad,
                c.sector,
                c.documento,
                c.cliente_fiscal,
                c.limite_credito,

                COALESCE(vp.balance, 0) AS balance,

                COALESCE(vp.cantidad_pendiente, 0) AS cantidad_pendiente,

                {estado_credito_sql} AS estado_credito,

                c.activo,
                c.created_at,
                c.version,

                GREATEST(
                    COALESCE(ce.total_comprado, 0) -
                    COALESCE(dc.total_devuelto, 0),
                    0
                ) AS total_comprado,

                COALESCE(
                    ce.cantidad_compras,
                    0
                ) AS cantidad_compras,

                COALESCE(
                    ce.ticket_promedio,
                    0
                ) AS ticket_promedio,

                ce.ultima_compra

            FROM clientes c

            {joins}

            WHERE {where_sql}

            ORDER BY {order_by}, c.nombre ASC

            LIMIT :limite
            OFFSET :offset
        """)

        resultado = await db.execute(
            data_query,
            params
        )

        clientes = [
            dict(row)
            for row in resultado.mappings().all()
        ]

        print(
            "CLIENTES CARGADOS:",
            {
                "empresa_uuid": str(empresa_uuid),
                "total": total,
                "pagina": pagina,
                "clientes": len(clientes)
            }
        )

        return {
            "ok": True,
            "data": clientes,
            "total": total,
            "pagina": pagina,
            "limite": limite,
            "totalPaginas": (
                (total + limite - 1) // limite
            )
        }

    except HTTPException:
        raise

    except Exception as e:
        print("ERROR CARGANDO CLIENTES:", str(e))

        raise HTTPException(
            status_code=500,
            detail="Error interno al cargar los clientes"
        )
   
        
""" PERMISOS """

@app.get("/usuarios/permisos")
async def obtener_permisos_usuario(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    etapa = "Autenticando usuario"
    usuario_id = None
    empresa_uuid = None

    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        usuario_id = usuario.id
        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        etapa = "Consultando permisos del usuario"

        resultado = await db.execute(
            text("""
                SELECT DISTINCT p.clave
                FROM usuario_roles ur
                INNER JOIN roles r
                    ON r.id = ur.rol_id
                INNER JOIN rol_permisos rp
                    ON rp.rol_id = ur.rol_id
                INNER JOIN permisos p
                    ON p.id = rp.permiso_id
                WHERE ur.usuario_id = :usuario_id
                    AND ur.deleted_at IS NULL
                    AND r.deleted_at IS NULL
                    AND rp.deleted_at IS NULL
                ORDER BY p.clave
            """),
            {
                "usuario_id": usuario_id
            }
        )

        permisos = [
            fila["clave"]
            for fila in resultado.mappings().all()
        ]

        return {
            "ok": True,
            "usuario_id": str(usuario_id),
            "empresa_uuid": str(empresa_uuid),
            "permisos": permisos,
            "cantidad": len(permisos)
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "ERROR OBTENIENDO PERMISOS:",
            {
                "etapa": etapa,
                "usuario_id": str(usuario_id) if usuario_id else None,
                "empresa_uuid": str(empresa_uuid) if empresa_uuid else None,
                "error": str(e)
            }
        )

        raise HTTPException(
            status_code=500,
            detail=f"No se pudieron obtener los permisos durante la etapa: {etapa}"
        )
        
        
        
""" CLIENTES """


@app.put("/clientes/{cliente_id}")
async def actualizar_cliente(
    cliente_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)
        empresa_uuid = str(usuario.empresa_uuid)

        try:
            cliente_uuid = UUID(cliente_id)
        except (ValueError, TypeError):
            raise ValueError("ID del cliente no es válido")

        datos = await request.json()

        if not isinstance(datos, dict):
            raise ValueError("Los datos del cliente no son válidos")

        nombre = str(datos.get("nombre") or "").strip()
        documento = datos.get("documento")
        telefono = datos.get("telefono")
        correo = datos.get("correo")
        direccion = datos.get("direccion")
        ciudad = datos.get("ciudad")
        sector = datos.get("sector")
        cliente_fiscal = datos.get("cliente_fiscal")

        try:
            limite_credito = Decimal(
                str(datos.get("limite_credito") or 0)
            )
        except (InvalidOperation, TypeError, ValueError):
            raise ValueError("El límite de crédito no es válido")

        if not nombre:
            raise ValueError("El nombre del cliente es obligatorio")

        if not limite_credito.is_finite() or limite_credito < 0:
            raise ValueError("El límite de crédito no es válido")

        if cliente_fiscal is not None and not isinstance(cliente_fiscal, bool):
            raise ValueError("El tipo de cliente fiscal no es válido")

        resultado = await db.execute(
            select(Cliente).where(
                Cliente.id == cliente_uuid,
                Cliente.empresa_uuid == empresa_uuid,
                Cliente.deleted_at.is_(None)
            )
        )

        cliente = resultado.scalar_one_or_none()

        if not cliente:
            raise HTTPException(
                status_code=404,
                detail="Cliente no encontrado"
            )

        cliente.nombre = nombre
        cliente.documento = documento or None
        cliente.telefono = telefono or None
        cliente.email = correo or None
        cliente.direccion = direccion or None
        cliente.ciudad = ciudad or None
        cliente.sector = sector or None
        cliente.limite_credito = limite_credito

        if cliente_fiscal is not None:
            cliente.cliente_fiscal = cliente_fiscal

        cliente.version = (cliente.version or 0) + 1
        cliente.sync_status = "synced"
        cliente.sync_cursor = await obtener_siguiente_clientes_cursor(
            db,
            empresa_uuid
        )
        cliente.updated_at = datetime.now(timezone.utc)

        await db.flush()

        await db.commit()

        return {
            "ok": True,
            "message": "Cliente actualizado correctamente",
            "data": {
                "id": str(cliente.id),
                "empresa_uuid": empresa_uuid,
                "nombre": cliente.nombre,
                "documento": cliente.documento,
                "telefono": cliente.telefono,
                "email": cliente.email,
                "direccion": cliente.direccion,
                "ciudad": cliente.ciudad,
                "sector": cliente.sector,
                "limite_credito": str(cliente.limite_credito),
                "cliente_fiscal": cliente.cliente_fiscal,
                "version": cliente.version,
                "sync_status": cliente.sync_status,
                "sync_cursor": cliente.sync_cursor,
                "updated_at": cliente.updated_at.isoformat()
            }
        }

    except HTTPException:
        await db.rollback()
        raise

    except ValueError as error:
        await db.rollback()

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        await db.rollback()

        logger.exception("ERROR ACTUALIZANDO CLIENTE")

        raise HTTPException(
            status_code=500,
            detail="Error interno al actualizar el cliente"
        )
  
  
@app.get("/clientes/{cliente_id}/ventas")
async def obtener_ventas_cliente(
    cliente_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        q = await db.execute(
            select(Cliente).where(
                Cliente.id == cliente_id,
                Cliente.empresa_uuid == empresa_uuid
            )
        )

        cliente = q.scalar_one_or_none()

        if not cliente:
            raise HTTPException(
                status_code=404,
                detail="No se encontró el cliente"
            )

        q_ventas = await db.execute(
            text("""
                SELECT
                    v.id,
                    v.cliente_id,
                    v.fecha,
                    v.total,
                    v.monto_pagado,

                    GREATEST(
                        COALESCE(v.monto_pendiente, 0) -
                        COALESCE(dv.total_devuelto, 0),
                        0
                    ) AS monto_pendiente,

                    CASE
                        WHEN COALESCE(dv.total_devuelto, 0) >=
                             COALESCE(v.total, 0) - 0.01
                             AND COALESCE(dv.total_devoluciones, 0) > 0
                        THEN 'devuelta'
                        ELSE v.estado
                    END AS estado,

                    COALESCE(dv.total_devuelto, 0) AS total_devuelto,

                    CASE
                        WHEN COALESCE(dv.total_devuelto, 0) >=
                             COALESCE(v.total, 0) - 0.01
                             AND COALESCE(dv.total_devoluciones, 0) > 0
                        THEN TRUE
                        ELSE FALSE
                    END AS devolucion_total

                FROM ventas v

                LEFT JOIN (
                    SELECT
                        venta_id,
                        SUM(total) AS total_devuelto,
                        COUNT(*) AS total_devoluciones
                    FROM devoluciones
                    WHERE estado = 'completada'
                    GROUP BY venta_id
                ) dv ON dv.venta_id = v.id

                WHERE v.cliente_id = :cliente_id
                  AND v.empresa_uuid = :empresa_uuid

                ORDER BY v.fecha DESC, v.id DESC
            """),
            {
                "cliente_id": cliente_id,
                "empresa_uuid": str(empresa_uuid)
            }
        )

        ventas = [
            dict(row)
            for row in q_ventas.mappings().all()
        ]

        return {
            "ok": True,
            "ventas": ventas
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "ERROR OBTENIENDO VENTAS DEL CLIENTE:",
            str(e)
        )

        raise HTTPException(
            status_code=500,
            detail="No se pudieron obtener las ventas del cliente"
        )
 
 
@app.post("/clientes")
async def registrar_cliente(
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)
        empresa_uuid = str(usuario.empresa_uuid)

        datos = await request.json()

        if not isinstance(datos, dict):
            raise ValueError("Los datos del cliente no son válidos")

        nombre = str(datos.get("nombre") or "").strip()

        documento = str(datos.get("documento") or "").strip()
        documento = "".join(documento.split())

        telefono = datos.get("telefono")
        email = datos.get("email") or datos.get("correo")
        direccion = datos.get("direccion")
        ciudad = datos.get("ciudad")
        sector = datos.get("sector")
        cliente_fiscal = datos.get("cliente_fiscal", False)

        try:
            limite_credito = Decimal(
                str(datos.get("limite_credito") or 0)
            )
        except (InvalidOperation, TypeError, ValueError):
            raise ValueError("El límite de crédito no es válido")

        if not nombre:
            raise ValueError("El nombre es obligatorio")

        if not limite_credito.is_finite() or limite_credito < 0:
            raise ValueError("El límite de crédito no es válido")

        if not isinstance(cliente_fiscal, bool):
            raise ValueError("El tipo de cliente fiscal no es válido")

        if documento:
            resultado = await db.execute(
                select(Cliente.id).where(
                    Cliente.empresa_uuid == empresa_uuid,
                    Cliente.documento == documento,
                    Cliente.deleted_at.is_(None)
                ).limit(1)
            )

            if resultado.scalar_one_or_none():
                raise ValueError("Este documento ya está registrado")

        codigo = ""

        if documento:
            solo_numeros = "".join(
                c for c in documento if c.isdigit()
            )

            codigo_base = solo_numeros[-6:].zfill(6)

            codigo_final = codigo_base
            contador = 1

            while True:
                existe_codigo = await db.execute(
                    select(Cliente.id).where(
                        Cliente.empresa_uuid == empresa_uuid,
                        Cliente.codigo == codigo_final,
                        Cliente.deleted_at.is_(None)
                    ).limit(1)
                )

                if existe_codigo.scalar_one_or_none() is None:
                    codigo = codigo_final
                    break

                nuevo = int(codigo_base) + contador

                codigo_final = str(nuevo).zfill(6)[-6:]

                contador += 1

        else:
            secuencia = await db.execute(
                select(
                    func.coalesce(
                        func.max(
                            cast(
                                func.substring(Cliente.codigo, 2),
                                Integer
                            )
                        ),
                        0
                    ) + 1
                ).where(
                    Cliente.empresa_uuid == empresa_uuid,
                    Cliente.codigo.op("~")("^C[0-9]{6}$"),
                    Cliente.deleted_at.is_(None)
                )
            )

            numero = secuencia.scalar_one()

            codigo = "C" + str(numero).zfill(6)[-6:]

        ahora = datetime.now(timezone.utc)

        sync_cursor = await obtener_siguiente_clientes_cursor(
            db,
            empresa_uuid
        )

        cliente = Cliente(
            id=uuid.uuid4(),
            empresa_uuid=empresa_uuid,
            codigo=codigo,
            nombre=nombre,
            documento=documento or None,
            telefono=str(telefono).strip() if telefono else None,
            email=str(email).strip() if email else None,
            direccion=str(direccion).strip() if direccion else None,
            ciudad=str(ciudad).strip() if ciudad else None,
            sector=str(sector).strip() if sector else None,
            limite_credito=limite_credito,
            cliente_fiscal=cliente_fiscal,

            version=1,
            sync_status="synced",
            sync_cursor=sync_cursor,

            created_at=ahora,
            updated_at=ahora,
            deleted_at=None
        )

        db.add(cliente)

        await db.flush()

        await db.commit()

        return {
            "ok": True,
            "message": "Cliente registrado correctamente",
            "data": {
                "id": str(cliente.id),
                "empresa_uuid": empresa_uuid,
                "codigo": cliente.codigo,
                "nombre": cliente.nombre,
                "documento": cliente.documento,
                "telefono": cliente.telefono,
                "email": cliente.email,
                "direccion": cliente.direccion,
                "ciudad": cliente.ciudad,
                "sector": cliente.sector,
                "limite_credito": str(cliente.limite_credito),
                "cliente_fiscal": cliente.cliente_fiscal,

                "version": cliente.version,
                "sync_status": cliente.sync_status,
                "sync_cursor": cliente.sync_cursor,

                "created_at": cliente.created_at.isoformat() if cliente.created_at else None,
                "updated_at": cliente.updated_at.isoformat() if cliente.updated_at else None
            }
        }

    except HTTPException:
        await db.rollback()
        raise

    except ValueError as error:
        await db.rollback()

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except IntegrityError:
        await db.rollback()

        logger.exception("CONFLICTO AL REGISTRAR CLIENTE")

        raise HTTPException(
            status_code=409,
            detail="No se pudo registrar el cliente porque existe un registro duplicado"
        )

    except Exception:
        await db.rollback()

        logger.exception("ERROR REGISTRANDO CLIENTE")

        raise HTTPException(
            status_code=500,
            detail="Error interno al registrar el cliente"
        )
        
@app.delete("/clientes/{cliente_id}")
async def eliminar_cliente(
    cliente_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)
        empresa_uuid = str(usuario.empresa_uuid)

        datos = await request.json()

        contraseña = str(
            datos.get("contraseña", "")
        ).strip()

        if not contraseña:
            raise HTTPException(
                status_code=400,
                detail="La contraseña es requerida"
            )

        usuario_db = await db.execute(
            select(User).where(
                User.id == usuario.id,
                User.empresa_uuid == empresa_uuid
            )
        )

        user = usuario_db.scalar_one_or_none()

        if not user:
            raise HTTPException(
                status_code=401,
                detail="Usuario no encontrado"
            )

        if not pwd_context.verify(
            contraseña,
            user.password_hash
        ):
            raise HTTPException(
                status_code=401,
                detail="Contraseña incorrecta"
            )

        try:
            cliente_uuid = uuid.UUID(cliente_id)
        except (ValueError, TypeError):
            raise ValueError("El ID del cliente no es válido")

        resultado = await db.execute(
            select(Cliente)
            .where(
                Cliente.id == cliente_uuid,
                Cliente.empresa_uuid == empresa_uuid
            )
            .with_for_update()
            .limit(1)
        )

        cliente = resultado.scalar_one_or_none()

        if not cliente:
            raise HTTPException(
                status_code=404,
                detail="El cliente no existe"
            )

        if cliente.deleted_at is not None:
            raise ValueError("El cliente ya está eliminado")

        ahora = datetime.now(timezone.utc)

        sync_cursor = await obtener_siguiente_clientes_cursor(
            db,
            empresa_uuid
        )

        cliente.deleted_at = ahora
        cliente.activo = False
        cliente.version = (cliente.version or 0) + 1
        cliente.sync_status = "synced"
        cliente.sync_cursor = sync_cursor
        cliente.updated_at = ahora

        await db.flush()
        await db.commit()

        return {
            "ok": True,
            "message": "Cliente eliminado correctamente",
            "data": {
                "id": str(cliente.id),
                "empresa_uuid": empresa_uuid,
                "codigo": cliente.codigo,
                "nombre": cliente.nombre,
                "version": cliente.version,
                "sync_status": cliente.sync_status,
                "sync_cursor": cliente.sync_cursor,
                "activo": cliente.activo,
                "deleted_at": cliente.deleted_at.isoformat(),
                "updated_at": cliente.updated_at.isoformat()
            }
        }

    except HTTPException:
        await db.rollback()
        raise

    except ValueError as error:
        await db.rollback()

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception:
        await db.rollback()

        logger.exception("ERROR ELIMINANDO CLIENTE")

        raise HTTPException(
            status_code=500,
            detail="Error interno al eliminar el cliente"
        )
        
@app.get("/clientes/{cliente_id}/abonos")
async def obtener_abonos_cliente(
    cliente_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)

        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        if not cliente_id:
            raise HTTPException(
                status_code=400,
                detail="El cliente es obligatorio"
            )

        q = await db.execute(
            select(Cliente.id).where(
                Cliente.id == cliente_id,
                Cliente.empresa_uuid == empresa_uuid
            )
        )

        cliente = q.scalar_one_or_none()

        if not cliente:
            raise HTTPException(
                status_code=404,
                detail="No se encontró el cliente"
            )

        q_abonos = await db.execute(
            text("""
                SELECT
                    a.id,
                    a.empresa_uuid,
                    a.cliente_id,
                    a.venta_id,
                    a.monto_total,
                    a.usuario_id,
                    u.usuario AS usuario_nombre,
                    a.caja_id,
                    a.observacion,
                    a.estado,
                    a.fecha,
                    a.created_at,
                    a.updated_at

                FROM abonos_clientes a

                LEFT JOIN usuarios u
                    ON u.id = a.usuario_id
                    AND u.empresa_uuid = a.empresa_uuid

                WHERE a.cliente_id = :cliente_id
                  AND a.empresa_uuid = :empresa_uuid

                ORDER BY a.fecha DESC, a.id DESC
            """),
            {
                "cliente_id": cliente_id,
                "empresa_uuid": str(empresa_uuid)
            }
        )

        abonos = [
            dict(row)
            for row in q_abonos.mappings().all()
        ]

        return {
            "ok": True,
            "abonos": abonos
        }

    except HTTPException:
        raise

    except Exception as e:
        print(
            "ERROR OBTENIENDO ABONOS DEL CLIENTE:",
            str(e)
        )

        raise HTTPException(
            status_code=500,
            detail="No se pudieron obtener los abonos del cliente"
        )
        
        
""" SUPLIDORES """

@app.get("/suplidores/cargar")
async def cargar_suplidores(
    request: Request,
    busqueda: str = "",
    estado: str = "Todos",
    ordenar: str = "reciente",
    pagina: int = 1,
    porPagina: int = 10,
    db: AsyncSession = Depends(get_db)
):
    try:
        usuario = await obtener_usuario_web_autenticado(request, db)
        empresa_uuid = usuario.empresa_uuid

        if not empresa_uuid:
            raise HTTPException(
                status_code=403,
                detail="El usuario no tiene una empresa asignada"
            )

        pagina = max(1, pagina)
        porPagina = max(1, min(porPagina, 100))
        offset = (pagina - 1) * porPagina

        condiciones = [
            "s.empresa_uuid = :empresa_uuid",
            "s.deleted_at IS NULL"
        ]

        params = {
            "empresa_uuid": empresa_uuid
        }

        if busqueda.strip():
            condiciones.append("""
                (
                    s.nombre ILIKE :busqueda
                    OR s.rnc ILIKE :busqueda
                    OR s.contacto ILIKE :busqueda
                    OR s.correo ILIKE :busqueda
                    OR s.telefono ILIKE :busqueda
                )
            """)

            params["busqueda"] = f"%{busqueda.strip()}%"

        if estado != "Todos":
            condiciones.append("s.activo = :activo")

            params["activo"] = estado.lower() == "activo"

        where_sql = " AND ".join(condiciones)

        ordenamientos = {
            "reciente": "s.created_at DESC",
            "antiguo": "s.created_at ASC",
            "nombre-asc": "s.nombre ASC",
            "nombre-desc": "s.nombre DESC"
        }

        order_by = ordenamientos.get(
            ordenar,
            ordenamientos["reciente"]
        )

        joins = """
            LEFT JOIN LATERAL (
                SELECT
                    c.id,
                    c.created_at
                FROM compras c
                WHERE c.suplidor_id = s.id
                    AND c.empresa_uuid = :empresa_uuid
                    AND c.deleted_at IS NULL
                ORDER BY c.created_at DESC
                LIMIT 1
            ) uc ON true
        """

        count_query = text(f"""
            SELECT COUNT(*)::int
            FROM suplidores s
            WHERE {where_sql}
        """)

        count_result = await db.execute(
            count_query,
            params
        )

        total = count_result.scalar() or 0

        params["limite"] = porPagina
        params["offset"] = offset

        data_query = text(f"""
            SELECT
                s.id,
                s.numero_suplidor,
                s.nombre,
                s.rnc,
                s.contacto,
                s.correo,
                s.telefono,
                s.direccion,
                s.activo,
                s.created_at,
                s.updated_at,

                uc.id AS ultima_compra_id,
                uc.created_at AS ultima_compra_fecha

            FROM suplidores s

            {joins}

            WHERE {where_sql}

            ORDER BY {order_by}

            LIMIT :limite
            OFFSET :offset
        """)

        resultado = await db.execute(
            data_query,
            params
        )

        suplidores = [
            dict(row)
            for row in resultado.mappings().all()
        ]

        print(
            "SUPLIDORES CARGADOS:",
            {
                "empresa_uuid": str(empresa_uuid),
                "total": total,
                "pagina": pagina,
                "suplidores": len(suplidores)
            }
        )

        return {
            "ok": True,
            "data": suplidores,
            "total": total,
            "pagina": pagina,
            "porPagina": porPagina,
            "totalPaginas": (
                (total + porPagina - 1) // porPagina
            )
        }

    except HTTPException:
        raise

    except Exception as e:
        print("ERROR CARGANDO SUPLIDORES:", str(e))

        raise HTTPException(
            status_code=500,
            detail="Error interno al cargar los suplidores"
        )
        
        