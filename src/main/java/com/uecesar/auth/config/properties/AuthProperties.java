package com.uecesar.auth.config.properties;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;

/**
 * Propiedades raíz de configuración del módulo de autenticación (prefijo {@code auth}).
 */
@Getter
@Setter
@ConfigurationProperties(prefix = "auth")
public class AuthProperties {

    /**
     * Habilita o deshabilita la auto-configuración del módulo de autenticación.
     * Por defecto: {@code true}.
     */
    private boolean enabled = true;

    /**
     * Propiedades de configuración de tokens JWT.
     */
    @NestedConfigurationProperty
    private JwtProperties jwt = new JwtProperties();

    /**
     * Configuración del mecanismo de lista negra (Revocación / Logout).
     */
    @NestedConfigurationProperty
    private BlacklistProperties blacklist = new BlacklistProperties();

    /**
     * Configuración de Rate Limiting (Bucket4j).
     */
    @NestedConfigurationProperty
    private RateLimitProperties rateLimit = new RateLimitProperties();
}
