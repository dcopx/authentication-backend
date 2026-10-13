package com.uecesar.auth.config.properties;

import lombok.Getter;
import lombok.Setter;

/**
 * Propiedades de configuración para la protección de endpoints contra ataques de fuerza bruta
 * utilizando el algoritmo Token Bucket (Bucket4j).
 * <p>Los valores asignados en los campos son <b>valores por defecto (fallback)</b>.
 * En los proyectos consumidores se sobreescriben en el archivo {@code application.properties}
 * o {@code application.yml} bajo el prefijo {@code auth.rate-limit.*}.</p>
 */
@Getter
@Setter
public class RateLimitProperties {

    /**
     * Activa o desactiva la protección por Rate Limiting.
     * <p>Propiedad externa: {@code auth.rate-limit.enabled}</p>
     * Por defecto: {@code true}.
     */
    private boolean enabled = true;

    /**
     * Número máximo de peticiones permitidas en la ventana de tiempo por dirección IP.
     * <p>Propiedad externa: {@code auth.rate-limit.capacity}</p>
     * Por defecto: 5 peticiones.
     */
    private long capacity = 5;

    /**
     * Duración en minutos de la ventana para recargar el cupo de peticiones.
     * <p>Propiedad externa: {@code auth.rate-limit.duration-minutes}</p>
     * Por defecto: 15 minutos.
     */
    private long durationMinutes = 15;

    /**
     * Patrón de ruta HTTP a proteger con Rate Limiting.
     * <p>Propiedad externa: {@code auth.rate-limit.path}</p>
     * Por defecto: {@code "/api/v1/auth/login"}.
     */
    private String path = "/api/v1/auth/login";
}
