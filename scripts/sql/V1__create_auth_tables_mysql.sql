-- =============================================================================
-- Script de Creación de Tablas de Autenticación para MySQL / MariaDB
-- auth-spring-boot-starter
-- =============================================================================

-- 1. Eliminación previa en orden por dependencias de Claves Foráneas
DROP TABLE IF EXISTS auth_refresh_tokens;
DROP TABLE IF EXISTS auth_usuarios;

-- 2. Creación de Tabla de Usuarios
CREATE TABLE auth_usuarios (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(150) NULL UNIQUE,
    nombre_completo VARCHAR(200) NULL,
    esta_activo TINYINT(1) NOT NULL DEFAULT 1,
    fecha_creacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fecha_modificacion DATETIME NULL ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_auth_usuarios_username (username),
    INDEX idx_auth_usuarios_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Creación de Tabla de Refresh Tokens
CREATE TABLE auth_refresh_tokens (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    usuario_id BIGINT NOT NULL,
    token VARCHAR(255) NOT NULL UNIQUE,
    expiry_date DATETIME NOT NULL,
    fecha_creacion DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_auth_refresh_tokens_usuario FOREIGN KEY (usuario_id)
        REFERENCES auth_usuarios(id) ON DELETE CASCADE,
    INDEX idx_auth_refresh_tokens_usuario_id (usuario_id),
    INDEX idx_auth_refresh_tokens_token (token)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- Usuario Inicial de Ejemplo
-- Usuario: admin
-- Password inicial: admin123
-- =============================================================================
INSERT INTO auth_usuarios (id, username, password_hash, email, nombre_completo, esta_activo, fecha_creacion)
VALUES (1, 'admin', '$2a$10$8.UnVuG9HHgffUDAlk8qfOuVGkqRzgVymGe07xd00DMxs.AQubh4a', 'admin@example.com', 'Administrador Inicial', 1, NOW());
