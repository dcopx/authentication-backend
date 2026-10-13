package com.uecesar.auth.config.properties;

import lombok.Getter;
import lombok.Setter;

/**
 * Propiedades de configuración para la emisión y verificación de tokens JWT.
 * <p>Los valores asignados en los campos son <b>valores por defecto (fallback)</b> para que el starter
 * funcione en entornos de desarrollo sin requerir configuración manual inicial.
 * En proyectos consumidores se sobreescriben desde el {@code application.properties},
 * variables de entorno o HashiCorp Vault.</p>
 */
@Getter
@Setter
public class JwtProperties {

    /**
     * Clave secreta para la firma HMAC512.
     * <p>Sobreescribible vía:</p>
     * <ul>
     *   <li>{@code auth.jwt.secret} (estándar del starter)</li>
     *   <li>{@code jwt.secret} (retrocompatibilidad directa con Vault y boleto-backend)</li>
     *   <li>Variable de entorno: {@code AUTH_JWT_SECRET}</li>
     * </ul>
     */
    private String secret = "default-insecure-secret-key-please-override-in-production-with-at-least-64-characters";

    /**
     * Tiempo de expiración del token de acceso (en milisegundos).
     * <p>Sobreescribible vía {@code auth.jwt.expiration-ms} o {@code jwt.expiration.ms}.</p>
     * Por defecto: 1 hora (3,600,000 ms).
     */
    private long expirationMs = 3600000L;

    /**
     * Tiempo de expiración del refresh token (en milisegundos).
     * <p>Sobreescribible vía {@code auth.jwt.refresh-expiration-ms} o {@code jwt.refresh.expiration.ms}.</p>
     * Por defecto: 7 días (604,800,000 ms).
     */
    private long refreshExpirationMs = 604800000L;

    /**
     * Emisor del token (claim {@code iss}).
     * <p>Sobreescribible vía {@code auth.jwt.issuer}.</p>
     * Por defecto: {@code "auth-starter"}.
     */
    private String issuer = "auth-starter";
}
