CREATE TABLE IF NOT EXISTS push_subscriptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    empresa_uuid VARCHAR(36) NOT NULL
        REFERENCES empresa(uuid) ON DELETE CASCADE,
    usuario_uuid UUID NOT NULL
        REFERENCES usuarios(id) ON DELETE CASCADE,
    endpoint TEXT NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    dispositivo VARCHAR(255),
    fecha_creacion TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fecha_actualizacion TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_push_subscriptions_endpoint UNIQUE (endpoint),
    CONSTRAINT ck_push_subscriptions_https
        CHECK (endpoint LIKE 'https://%'),
    CONSTRAINT ck_push_subscriptions_keys_not_empty
        CHECK (length(p256dh) > 0 AND length(auth) > 0)
);

CREATE INDEX IF NOT EXISTS ix_push_subscriptions_empresa_usuario_activo
    ON push_subscriptions (empresa_uuid, usuario_uuid, activo);
