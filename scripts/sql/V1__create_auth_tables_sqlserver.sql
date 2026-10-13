-- =============================================================================
-- Script de Creación de Tablas de Autenticación para Microsoft SQL Server
-- auth-spring-boot-starter
-- =============================================================================

-- 1. Eliminación previa en orden por dependencias de Claves Foráneas
IF OBJECT_ID('dbo.auth_refresh_tokens', 'U') IS NOT NULL DROP TABLE dbo.auth_refresh_tokens;
IF OBJECT_ID('dbo.auth_usuarios', 'U') IS NOT NULL DROP TABLE dbo.auth_usuarios;
GO

-- 2. Creación de Tabla de Usuarios
CREATE TABLE dbo.auth_usuarios (
    id BIGINT IDENTITY(1,1) NOT NULL,
    username VARCHAR(100) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(150) NULL,
    nombre_completo VARCHAR(200) NULL,
    esta_activo BIT NOT NULL DEFAULT 1,
    fecha_creacion DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    fecha_modificacion DATETIME2 NULL,
    CONSTRAINT PK_auth_usuarios PRIMARY KEY (id),
    CONSTRAINT UQ_auth_usuarios_username UNIQUE (username)
);

CREATE NONCLUSTERED INDEX IX_auth_usuarios_username ON dbo.auth_usuarios(username);
CREATE NONCLUSTERED INDEX IX_auth_usuarios_email ON dbo.auth_usuarios(email) WHERE email IS NOT NULL;
GO

-- 3. Creación de Tabla de Refresh Tokens
CREATE TABLE dbo.auth_refresh_tokens (
    id BIGINT IDENTITY(1,1) NOT NULL,
    usuario_id BIGINT NOT NULL,
    token VARCHAR(255) NOT NULL,
    expiry_date DATETIME2 NOT NULL,
    fecha_creacion DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT PK_auth_refresh_tokens PRIMARY KEY (id),
    CONSTRAINT UQ_auth_refresh_tokens_token UNIQUE (token),
    CONSTRAINT FK_auth_refresh_tokens_usuario FOREIGN KEY (usuario_id)
        REFERENCES dbo.auth_usuarios(id) ON DELETE CASCADE
);

CREATE NONCLUSTERED INDEX IX_auth_refresh_tokens_usuario_id ON dbo.auth_refresh_tokens(usuario_id);
CREATE NONCLUSTERED INDEX IX_auth_refresh_tokens_token ON dbo.auth_refresh_tokens(token);
GO

-- =============================================================================
-- Usuario Inicial de Ejemplo
-- Usuario: admin
-- Password inicial: admin123
-- =============================================================================
INSERT INTO dbo.auth_usuarios (username, password_hash, email, nombre_completo, esta_activo, fecha_creacion)
VALUES ('admin', '$2a$10$8.UnVuG9HHgffUDAlk8qfOuVGkqRzgVymGe07xd00DMxs.AQubh4a', 'admin@example.com', 'Administrador Inicial', 1, SYSUTCDATETIME());
GO
