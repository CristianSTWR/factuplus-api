CREATE TABLE IF NOT EXISTS alertas_stock (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    empresa_uuid VARCHAR(36) NOT NULL
        REFERENCES empresa(uuid) ON DELETE CASCADE,
    producto_id UUID NOT NULL
        REFERENCES productos(id) ON DELETE CASCADE,
    movimiento_id UUID NULL,
    tipo VARCHAR(20) NOT NULL
        CHECK (tipo IN ('stock_bajo', 'agotado')),
    stock_antes NUMERIC(12, 3) NOT NULL,
    stock_actual NUMERIC(12, 3) NOT NULL,
    stock_minimo NUMERIC(12, 3) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_alertas_stock_empresa_movimiento
        UNIQUE (empresa_uuid, movimiento_id)
);

CREATE INDEX IF NOT EXISTS ix_alertas_stock_empresa_uuid
    ON alertas_stock (empresa_uuid);

CREATE INDEX IF NOT EXISTS ix_alertas_stock_producto_id
    ON alertas_stock (producto_id);
