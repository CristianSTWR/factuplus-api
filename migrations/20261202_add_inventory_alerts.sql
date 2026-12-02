CREATE TABLE IF NOT EXISTS alertas_inventario (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    empresa_uuid VARCHAR(36) NOT NULL,
    producto_id UUID NOT NULL,
    nombre_producto TEXT NOT NULL,
    movimiento_id UUID NOT NULL,
    estado_anterior VARCHAR(20) NOT NULL,
    estado_nuevo VARCHAR(20) NOT NULL,
    stock_antes NUMERIC(12, 3) NOT NULL,
    stock_despues NUMERIC(12, 3) NOT NULL,
    stock_minimo NUMERIC(12, 3) NOT NULL,
    creada_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_alertas_inventario_empresa_movimiento
        UNIQUE (empresa_uuid, movimiento_id)
);

CREATE INDEX IF NOT EXISTS ix_alertas_inventario_empresa_creada
    ON alertas_inventario (empresa_uuid, creada_at);

CREATE TABLE IF NOT EXISTS preferencias_alertas_inventario (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    empresa_uuid VARCHAR(36) NOT NULL,
    usuario_uuid UUID NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
    notificar_stock_bajo BOOLEAN NOT NULL DEFAULT FALSE,
    notificar_agotado BOOLEAN NOT NULL DEFAULT FALSE,
    actualizado_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_preferencias_alertas_inventario_usuario
        UNIQUE (empresa_uuid, usuario_uuid)
);
