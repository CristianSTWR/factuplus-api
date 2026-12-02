import asyncio
import json
import logging
import re
from datetime import datetime, timezone

from py_vapid import Vapid01
from pywebpush import WebPushException, webpush
from sqlalchemy import String, and_, cast, exists, func, or_, select, update

from config import VAPID_PRIVATE_KEY, VAPID_SUBJECT
from db import AsyncSessionLocal
from models import (
    Permiso,
    PreferenciaAlertaInventario,
    PushSubscription,
    Rol,
    RolPermiso,
    User,
    UsuarioRol,
)

logger = logging.getLogger("factuplus")


def _cargar_clave_vapid(valor: str) -> Vapid01:
    clave = valor.strip().strip("\"'").strip()
    clave = (
        clave.replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\r", "\n")
    ).strip()

    if "-----BEGIN " in clave:
        coincidencia = re.fullmatch(
            r"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)\s*-----END \1-----",
            clave,
            flags=re.DOTALL,
        )
        if not coincidencia:
            raise ValueError("El PEM VAPID está incompleto o mal formado")

        tipo, contenido = coincidencia.groups()
        pem = (
            f"-----BEGIN {tipo}-----\n"
            f"{''.join(contenido.split())}\n"
            f"-----END {tipo}-----"
        )
        return Vapid01.from_pem(pem.encode("ascii"))

    return Vapid01.from_string(clave)


def _permisos_de_inventario():
    texto_permiso = func.lower(
        func.coalesce(Permiso.modulo, "")
        + " "
        + Permiso.clave
        + " "
        + func.coalesce(Permiso.descripcion, "")
    )
    return or_(
        texto_permiso.like("%inventario%"),
        texto_permiso.like("%producto%"),
        texto_permiso.like("%stock%"),
    )


def _usuarios_con_permiso_inventario(empresa_uuid):
    roles_activos = and_(
        UsuarioRol.deleted_at.is_(None),
        cast(UsuarioRol.empresa_uuid, String) == empresa_uuid,
        Rol.empresa_uuid == empresa_uuid,
        Rol.deleted_at.is_(None),
    )
    administrador = exists(
        select(1)
        .select_from(UsuarioRol)
        .join(Rol, Rol.id == UsuarioRol.rol_id)
        .where(
            UsuarioRol.usuario_id == User.id,
            roles_activos,
            Rol.nivel == 1,
        )
    )
    permiso_inventario = exists(
        select(1)
        .select_from(UsuarioRol)
        .join(Rol, Rol.id == UsuarioRol.rol_id)
        .join(
            RolPermiso,
            and_(
                RolPermiso.rol_id == Rol.id,
                RolPermiso.empresa_uuid == empresa_uuid,
                RolPermiso.deleted_at.is_(None),
            ),
        )
        .join(Permiso, Permiso.id == RolPermiso.permiso_id)
        .where(
            UsuarioRol.usuario_id == User.id,
            roles_activos,
            _permisos_de_inventario(),
        )
    )
    return select(User.id).where(
        User.empresa_uuid == empresa_uuid,
        User.activo.is_(True),
        User.deleted_at.is_(None),
        or_(administrador, permiso_inventario),
    )


async def enviar_notificacion_entrada_stock(
    empresa_uuid: str,
    producto_uuid: str,
    nombre_producto: str,
    cantidad: str,
    movimiento_id: str,
    tipo_alerta: str | None = None,
    stock_actual: str | None = None,
    stock_minimo: str | None = None,
    alerta_id: str | None = None,
) -> None:
    if not VAPID_PRIVATE_KEY:
        logger.error(
            "Web Push omitido: VAPID_PRIVATE_KEY no está configurada"
        )
        return

    try:
        async with AsyncSessionLocal() as db:
            consulta = (
                select(
                    PushSubscription.id,
                    PushSubscription.endpoint,
                    PushSubscription.p256dh,
                    PushSubscription.auth,
                )
                .join(
                    User,
                    and_(
                        User.id == PushSubscription.usuario_uuid,
                        User.empresa_uuid == PushSubscription.empresa_uuid,
                    ),
                )
                .where(
                    PushSubscription.empresa_uuid == empresa_uuid,
                    PushSubscription.activo.is_(True),
                    User.id.in_(_usuarios_con_permiso_inventario(empresa_uuid)),
                )
            )
            if tipo_alerta in ("stock_bajo", "agotado"):
                campo_preferencia = (
                    PreferenciaAlertaInventario.notificar_stock_bajo
                    if tipo_alerta == "stock_bajo"
                    else PreferenciaAlertaInventario.notificar_agotado
                )
                consulta = (
                    consulta.join(
                        PreferenciaAlertaInventario,
                        and_(
                            PreferenciaAlertaInventario.usuario_uuid == User.id,
                            PreferenciaAlertaInventario.empresa_uuid
                            == empresa_uuid,
                        ),
                    )
                    .where(campo_preferencia.is_(True))
                )
            result = await db.execute(consulta)
            subscriptions = [
                {
                    "id": row.id,
                    "endpoint": row.endpoint,
                    "p256dh": row.p256dh,
                    "auth": row.auth,
                }
                for row in result.all()
            ]
    except Exception:
        logger.exception(
            "Error consultando suscripciones Push de empresa %s",
            empresa_uuid,
        )
        return

    if not subscriptions:
        try:
            async with AsyncSessionLocal() as db:
                total_activas = await db.scalar(
                    select(func.count())
                    .select_from(PushSubscription)
                    .where(
                        PushSubscription.empresa_uuid == empresa_uuid,
                        PushSubscription.activo.is_(True),
                    )
                )
                usuarios_elegibles = await db.scalar(
                    select(func.count())
                    .select_from(User)
                    .where(
                        User.id.in_(
                            _usuarios_con_permiso_inventario(empresa_uuid)
                        )
                    )
                )
            logger.warning(
                "Push de stock sin destinatarios: empresa=%s, "
                "suscripciones_activas=%s, usuarios_elegibles=%s",
                empresa_uuid,
                total_activas or 0,
                usuarios_elegibles or 0,
            )
        except Exception:
            logger.exception(
                "Error obteniendo diagnóstico de destinatarios Push "
                "para empresa %s",
                empresa_uuid,
            )
        return

    try:
        vapid = _cargar_clave_vapid(VAPID_PRIVATE_KEY)
    except Exception:
        logger.exception("VAPID_PRIVATE_KEY no contiene una clave PEM válida")
        return

    if tipo_alerta == "stock_bajo":
        titulo = "Stock bajo"
        cuerpo = (
            f"{nombre_producto} tiene {stock_actual} unidades "
            f"(mínimo: {stock_minimo})."
        )
    elif tipo_alerta == "agotado":
        titulo = "Producto agotado"
        cuerpo = f"{nombre_producto} no tiene unidades disponibles."
    else:
        titulo = "Stock actualizado 📦"
        cuerpo = f"Se agregaron {cantidad} unidades de {nombre_producto}."

    payload = json.dumps(
        {
            "title": titulo,
            "body": cuerpo,
            "url": f"/inventario?producto={producto_uuid}",
            "tag": f"alerta-stock-{alerta_id or movimiento_id}",
            "data": {"alerta_id": alerta_id} if alerta_id else {},
        },
        ensure_ascii=False,
    )
    expiradas = []
    limite_concurrencia = asyncio.Semaphore(20)

    async def enviar(subscription):
        async with limite_concurrencia:
            try:
                response = await asyncio.to_thread(
                    webpush,
                    subscription_info={
                        "endpoint": subscription["endpoint"],
                        "keys": {
                            "p256dh": subscription["p256dh"],
                            "auth": subscription["auth"],
                        },
                    },
                    data=payload,
                    vapid_private_key=vapid,
                    vapid_claims={"sub": VAPID_SUBJECT},
                    timeout=10,
                    ttl=3600,
                )
                logger.info(
                    "Push de stock aceptado por el proveedor: "
                    "suscripción=%s, HTTP %s",
                    subscription["id"],
                    getattr(response, "status_code", "desconocido"),
                )
            except WebPushException as error:
                status_code = getattr(
                    getattr(error, "response", None),
                    "status_code",
                    None,
                )
                if status_code in (404, 410):
                    expiradas.append(subscription["id"])
                    logger.info(
                        "Suscripción Push %s expirada (HTTP %s)",
                        subscription["id"],
                        status_code,
                    )
                else:
                    logger.exception(
                        "Error enviando Push a %s (HTTP %s)",
                        subscription["id"],
                        status_code,
                    )
            except Exception:
                logger.exception(
                    "Error inesperado enviando Push a %s",
                    subscription["id"],
                )

    await asyncio.gather(
        *(enviar(subscription) for subscription in subscriptions)
    )

    if expiradas:
        try:
            async with AsyncSessionLocal() as db:
                await db.execute(
                    update(PushSubscription)
                    .where(PushSubscription.id.in_(expiradas))
                    .values(
                        activo=False,
                        fecha_actualizacion=datetime.now(timezone.utc),
                    )
                )
                await db.commit()
        except Exception:
            logger.exception(
                "Error desactivando suscripciones Push expiradas"
            )
