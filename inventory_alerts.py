from datetime import datetime, timezone
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import and_, cast, exists, func, or_, select, String
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert

from models import (
    AlertaInventario,
    Permiso,
    PreferenciaAlertaInventario,
    Producto,
    Rol,
    RolPermiso,
    UsuarioRol,
)


ESTADO_DISPONIBLE = "disponible"
ESTADO_STOCK_BAJO = "stock_bajo"
ESTADO_AGOTADO = "agotado"


def clasificar_estado_stock(stock: Decimal, stock_minimo: Decimal) -> str:
    stock_decimal = Decimal(str(stock))
    minimo_decimal = Decimal(str(stock_minimo))
    if stock_decimal <= Decimal("0"):
        return ESTADO_AGOTADO
    if stock_decimal <= minimo_decimal:
        return ESTADO_STOCK_BAJO
    return ESTADO_DISPONIBLE


def determinar_tipo_alerta(
    estado_anterior: str,
    estado_nuevo: str,
) -> str | None:
    if estado_anterior == ESTADO_DISPONIBLE and estado_nuevo == ESTADO_STOCK_BAJO:
        return ESTADO_STOCK_BAJO
    if (
        estado_anterior in (ESTADO_DISPONIBLE, ESTADO_STOCK_BAJO)
        and estado_nuevo == ESTADO_AGOTADO
    ):
        return ESTADO_AGOTADO
    return None


async def registrar_alerta_inventario(
    db: AsyncSession,
    producto: Producto,
    movimiento_id: UUID,
    stock_antes: Decimal,
    stock_despues: Decimal,
) -> dict[str, Any] | None:
    anterior = Decimal(str(stock_antes))
    nuevo = Decimal(str(stock_despues))
    minimo = Decimal(str(producto.stock_minimo or 0))
    estado_anterior = clasificar_estado_stock(anterior, minimo)
    estado_nuevo = clasificar_estado_stock(nuevo, minimo)
    tipo_alerta = determinar_tipo_alerta(estado_anterior, estado_nuevo)
    if tipo_alerta is None:
        return None

    alerta_id = uuid4()
    creada_at = datetime.now(timezone.utc)
    sentencia = (
        insert(AlertaInventario)
        .values(
            id=alerta_id,
            empresa_uuid=str(producto.empresa_uuid),
            producto_id=producto.id,
            nombre_producto=producto.nombre,
            movimiento_id=movimiento_id,
            estado_anterior=estado_anterior,
            estado_nuevo=estado_nuevo,
            stock_antes=anterior,
            stock_despues=nuevo,
            stock_minimo=minimo,
            creada_at=creada_at,
        )
        .on_conflict_do_nothing(
            constraint="uq_alertas_inventario_empresa_movimiento"
        )
        .returning(AlertaInventario.id)
    )
    id_insertado = (await db.execute(sentencia)).scalar_one_or_none()
    if id_insertado is None:
        return None

    return {
        "id": str(alerta_id),
        "empresa_uuid": str(producto.empresa_uuid),
        "producto_id": str(producto.id),
        "nombre_producto": producto.nombre,
        "movimiento_id": str(movimiento_id),
        "tipo_alerta": tipo_alerta,
        "estado_anterior": estado_anterior,
        "estado_nuevo": estado_nuevo,
        "stock_antes": str(anterior),
        "stock_despues": str(nuevo),
        "stock_minimo": str(minimo),
        "creada_at": creada_at.isoformat(),
        "evento_ws": {
            "tipo": "alerta_inventario_actualizada",
            "accion": "creada",
            "alerta_id": str(alerta_id),
            "empresa_uuid": str(producto.empresa_uuid),
            "producto_id": str(producto.id),
            "nombre_producto": producto.nombre,
            "movimiento_id": str(movimiento_id),
            "tipo_alerta": tipo_alerta,
            "estado_anterior": estado_anterior,
            "estado_nuevo": estado_nuevo,
            "stock": str(nuevo),
            "stock_minimo": str(minimo),
            "creada_at": creada_at.isoformat(),
        },
    }


async def usuario_puede_ver_inventario(
    db: AsyncSession,
    usuario_id: UUID,
    empresa_uuid: str,
) -> bool:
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
            UsuarioRol.usuario_id == usuario_id,
            roles_activos,
            Rol.nivel == 1,
        )
    )
    texto_permiso = func.lower(
        func.coalesce(Permiso.modulo, "")
        + " "
        + Permiso.clave
        + " "
        + func.coalesce(Permiso.descripcion, "")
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
            UsuarioRol.usuario_id == usuario_id,
            roles_activos,
            or_(
                texto_permiso.like("%inventario%"),
                texto_permiso.like("%producto%"),
                texto_permiso.like("%stock%"),
            ),
        )
    )
    return bool(await db.scalar(select(or_(administrador, permiso_inventario))))


async def obtener_preferencia_alerta(
    db: AsyncSession,
    usuario_id: UUID,
    empresa_uuid: str,
) -> PreferenciaAlertaInventario | None:
    result = await db.execute(
        select(PreferenciaAlertaInventario).where(
            PreferenciaAlertaInventario.usuario_uuid == usuario_id,
            PreferenciaAlertaInventario.empresa_uuid == empresa_uuid,
        )
    )
    return result.scalar_one_or_none()
