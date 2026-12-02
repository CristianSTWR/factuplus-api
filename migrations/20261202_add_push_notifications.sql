CREATE TABLE IF NOT EXISTS push_notifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    empresa_uuid VARCHAR(36) NOT NULL
        REFERENCES empresa(uuid) ON DELETE CASCADE,
    usuario_uuid UUID NOT NULL
        REFERENCES usuarios(id) ON DELETE CASCADE,
    evento_key VARCHAR(255) NOT NULL,
    titulo VARCHAR(160) NOT NULL,
    cuerpo TEXT NOT NULL,
    url TEXT NOT NULL,
    leida_en TIMESTAMPTZ NULL,
    fecha_creacion TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_push_notifications_evento_usuario
        UNIQUE (empresa_uuid, usuario_uuid, evento_key)
);

CREATE INDEX IF NOT EXISTS ix_push_notifications_usuario_pendientes
    ON push_notifications (empresa_uuid, usuario_uuid, leida_en, fecha_creacion);
