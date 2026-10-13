-- =============================================================================
-- Script de Creación de Tablas de Autenticación para PostgreSQL
-- auth-spring-boot-starter
-- =============================================================================

-- 1. Eliminación previa en orden por dependencias de Claves Foráneas
DROP TABLE IF EXISTS auth_refresh_tokens CASCADE;
DROP TABLE IF EXISTS auth_usuarios CASCADE;

-- 2. Creación de Tabla de Usuarios
CREATE TABLE auth_usuarios (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(150) UNIQUE,
    nombre_completo VARCHAR(200),
    esta_activo BOOLEAN NOT NULL DEFAULT TRUE,
    fecha_creacion TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT NOW(),
    fecha_modificacion TIMESTAMP WITHOUT TIME ZONE
);

CREATE INDEX ix_auth_usuarios_username ON auth_usuarios(username);
CREATE INDEX ix_auth_usuarios_email ON auth_usuarios(email);

-- 3. Creación de Tabla de Refresh Tokens
CREATE TABLE auth_refresh_tokens (
    id BIGSERIAL PRIMARY KEY,
    usuario_id BIGINT NOT NULL,
    token VARCHAR(255) NOT NULL UNIQUE,
    expiry_date TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    fecha_creacion TIMESTAMP WITHOUT TIME ZONE NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_auth_refresh_tokens_usuario FOREIGN KEY (usuario_id)
        REFERENCES auth_usuarios(id) ON DELETE CASCADE
);

CREATE INDEX ix_auth_refresh_tokens_usuario_id ON auth_refresh_tokens(usuario_id);
CREATE INDEX ix_auth_refresh_tokens_token ON auth_refresh_tokens(token);

-- =============================================================================
-- Usuario Inicial de Ejemplo
-- Usuario: admin
-- Password inicial: admin123
-- =============================================================================
INSERT INTO auth_usuarios (username, password_hash, email, nombre_completo, esta_activo, fecha_creacion)
VALUES ('admin', '$2a$10$8.UnVuG9HHgffUDAlk8qfOuVGkqRzgVymGe07xd00DMxs.AQubh4a', 'admin@example.com', 'Administrador Inicial', TRUE, NOW());
