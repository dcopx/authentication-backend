# Auth Spring Boot Starter (`auth-spring-boot-starter`)

Librería modular y reutilizable de **Autenticación y Seguridad JWT** para proyectos Spring Boot (versiones 3.x y 4.x, Java 21+).

Extrae toda la infraestructura de seguridad en un componente reutilizable e independiente:
- **JWT (HMAC512 con Auth0)**: Generación, validación y extracción de claims (`userId`, `username`).
- **Lista Negra Inteligente (`auth.blacklist.type=AUTO`)**:
  - **Auto-detección**: Si tu proyecto tiene configurado Redis (`StringRedisTemplate`), utiliza Redis automáticamente sin configuración extra. Si no hay Redis, conmuta de forma transparente a **memoria local** con limpieza automática por TTL.
  - **Forzar Modos**: Puedes fijarlo a `IN_MEMORY`, `REDIS` o `NONE`.
- **Compatibilidad 100% con Vault y Nombres Legacy**:
  - Lee tanto `auth.jwt.secret` como `jwt.secret` (el formato original de `boleto-backend`).
  - Lee tanto `auth.jwt.expiration-ms` como `jwt.expiration.ms`.
  - Lee tanto `auth.jwt.refresh-expiration-ms` como `jwt.refresh.expiration.ms`.
  - Si usas HashiCorp Vault, mapea tus secretos directamente a esas propiedades. Si no usas Vault, puedes ponerlas en tu `application.properties` o en variables de entorno.
- **Protección contra Fuerza Bruta (Bucket4j)**: Rate Limiting por IP para `/api/v1/auth/login`.
- **Manejo uniforme de errores**: Respuestas estándar JSON (401 Unauthorized y 403 Forbidden) con `ApiResponse`.
- **Utilidades de Contexto**: [`SecurityUtils`](src/main/java/com/uecesar/auth/util/SecurityUtils.java) con documentación Javadoc completa visible en tu IDE para autocompletado y descripción de métodos.
- **Auditoría JPA Automática**: Registra un bean `AuditorAware<String>` para anotar entidades con `@CreatedBy` y `@LastModifiedBy`.

---

## 1. Instalación y Empaquetado

### Opción A: Archivo ZIP Portable (Recomendada para llevar a cualquier proyecto/máquina)
Puedes empaquetar toda la librería junto con su archivo `.pom`, fuentes y javadocs en un solo archivo comprimido listo para compartir:

```bash
./gradlew packageRepoZip
```

Esto generará el archivo:
📁 **`build/dist/auth-spring-boot-starter-1.0.0-repo.zip`** (aprox. 316 KB).

#### ¿Cómo usar el ZIP en tu nuevo proyecto?
1. Descomprime ese archivo `.zip` dentro de una carpeta en tu nuevo proyecto (por ejemplo en `mi-proyecto/repo/`).
2. En el `build.gradle` de tu nuevo proyecto:
   ```groovy
   repositories {
       mavenCentral()
       // Repositorio local empaquetado en tu propio proyecto
       maven {
           url uri("${projectDir}/repo")
       }
   }

   dependencies {
       // Gradle resolverá automáticamente el JAR y sus dependencias (JWT, Bucket4j, etc.)
       implementation 'com.uecesar:auth-spring-boot-starter:1.0.0'

       // Tu driver de BD (ej. SQL Server):
       runtimeOnly 'com.microsoft.sqlserver:mssql-jdbc'
   }
   ```
*Ventaja:* Al estar dentro de la carpeta de tu proyecto, puedes incluso versionarlo en Git o compartir el proyecto con otros desarrolladores sin que ellos tengan que compilar o configurar nada en su máquina.

---

### Opción B: Publicación en Repositorio Maven Local de la máquina (`~/.m2/repository`)
Si prefieres instalarlo globalmente en tu máquina para usarlo en proyectos locales sin copiar carpetas:

```bash
./gradlew publishToMavenLocal
```

En el `build.gradle` del nuevo proyecto:
```groovy
repositories {
    mavenCentral()
    mavenLocal()
}

dependencies {
    implementation 'com.uecesar:auth-spring-boot-starter:1.0.0'
}
```

## 2. Cómo usar en un Proyecto Futuro

### En `build.gradle` del nuevo proyecto:

```groovy
repositories {
    mavenCentral()
    mavenLocal() // Habilita la búsqueda en tu repositorio local
}

dependencies {
    // Importa el Starter de Autenticación
    implementation 'com.uecesar:auth-spring-boot-starter:1.0.0'

    // Driver de base de datos que uses en el proyecto (SQL Server, Postgres, MySQL...)
    runtimeOnly 'com.microsoft.sqlserver:mssql-jdbc'
    // runtimeOnly 'org.postgresql:postgresql'
    // runtimeOnly 'com.mysql:mysql-connector-j'

    // Opcional: Si este proyecto específico utiliza Redis (el starter lo detectará automáticamente)
    // implementation 'org.springframework.boot:spring-boot-starter-data-redis'

    // Opcional: Si este proyecto específico utiliza HashiCorp Vault
    // implementation 'org.springframework.cloud:spring-cloud-starter-vault-config'
}
```

---

## 3. Configuración (`application.properties`)

### Caso A: Proyecto que viene de `boleto-backend` (con Vault y Redis)
¡Cero cambios de nombres requeridos! El starter detecta las propiedades originales:
```properties
spring.config.import=vault://
spring.cloud.vault.host=192.168.10.12
spring.cloud.vault.port=8200
spring.cloud.vault.scheme=http
spring.cloud.vault.authentication=token
spring.cloud.vault.token=my-dev-token

# Secretos inyectados por Vault
jwt.secret=${jwt.secret}
jwt.expiration.ms=3600000
jwt.refresh.expiration.ms=604800000

# Redis (El starter lo detecta automáticamente y activa la lista negra distribuida)
spring.data.redis.host=192.168.10.12
spring.data.redis.port=6379
spring.data.redis.password=${redis.password}
```

### Caso B: Proyecto simple (sin Redis y sin Vault)
```properties
# JWT directo
auth.jwt.secret=mi-clave-secreta-super-segura-de-al-menos-64-caracteres-para-hmac512
auth.jwt.expiration-ms=3600000
auth.jwt.refresh-expiration-ms=604800000

# No necesitas configurar blacklist: el starter detecta que no hay Redis 
# y usa automáticamente memoria local con limpieza automática por TTL.
```

---

## 4. Creación de Tablas de Base de Datos

En la carpeta `scripts/sql/` tienes los scripts DDL listos para tu motor de base de datos:

- `scripts/sql/V1__create_auth_tables_sqlserver.sql` (Microsoft SQL Server)
- `scripts/sql/V1__create_auth_tables_postgresql.sql` (PostgreSQL)
- `scripts/sql/V1__create_auth_tables_mysql.sql` (MySQL / MariaDB)

### Tablas creadas:
1. `auth_usuarios`: Id, username, password_hash (BCrypt), email, nombre_completo, esta_activo, fechas de auditoría.
2. `auth_refresh_tokens`: Tokens de refresco con expiración vinculados a `auth_usuarios`.

*Incluyen un usuario inicial predeterminado (`admin` / `admin123`).*

---

## 5. Endpoints Disponibles Automáticamente

Al incluir el starter, estos endpoints quedan expuestos y funcionales:

| Método | Endpoint | Descripción | Body / Headers |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Inicia sesión y retorna token JWT + Refresh Token. | `{ "username": "admin", "password": "..." }` |
| `POST` | `/api/v1/auth/refresh` | Renueva un token de acceso expirado. | `{ "refreshToken": "uuid..." }` |
| `POST` | `/api/v1/auth/logout` | Revoca el token en Blacklist y limpia refresh tokens en BD. | `Authorization: Bearer <token>` |
| `GET` | `/api/v1/auth/me` | Retorna los datos del usuario autenticado actual. | `Authorization: Bearer <token>` |

---

## 6. Métodos con Javadoc (Tooltips en tu IDE)

Todos los métodos y clases públicas incluyen documentación **Javadoc** completa en español. Al escribir código en IntelliJ IDEA, VS Code o Eclipse verás la descripción, parámetros y retornos:

```java
import com.uecesar.auth.util.SecurityUtils;

@Service
public class MiServicio {

    public void miMetodo() {
        // Obtiene el username autenticado (ej. "admin")
        String username = SecurityUtils.getCurrentUsername().orElse("sistema");

        // Obtiene el ID numérico del usuario
        Long userId = SecurityUtils.getCurrentUserId().orElse(null);

        // Verifica si la petición cuenta con sesión activa
        if (SecurityUtils.isAuthenticated()) {
            // ...
        }
    }
}
```
