package com.uecesar.auth.config.properties;

import lombok.Getter;
import lombok.Setter;

/**
 * Propiedades de configuración para la lista negra de tokens revocados (Logout).
 */
@Getter
@Setter
public class BlacklistProperties {

    /**
     * Activa o desactiva la validación de tokens revocados (blacklist).
     */
    private boolean enabled = true;

    /**
     * Tipo de almacenamiento para la blacklist:
     * <ul>
     *   <li>{@link StorageType#AUTO}: Detección automática. Si existe un bean de Redis en la aplicación,
     *       utiliza Redis; si no, utiliza almacenamiento local en memoria con TTL.</li>
     *   <li>{@link StorageType#IN_MEMORY}: Fuerza el almacenamiento en memoria local (ConcurrentHashMap).</li>
     *   <li>{@link StorageType#REDIS}: Fuerza el almacenamiento en Redis (requiere conexión activa a Redis).</li>
     *   <li>{@link StorageType#NONE}: Desactiva la lista negra por completo.</li>
     * </ul>
     */
    private StorageType type = StorageType.AUTO;

    /**
     * Prefijo para las claves almacenadas en Redis o Memoria.
     * Por defecto: {@code "jwt:blacklist:"}.
     */
    private String prefix = "jwt:blacklist:";

    public enum StorageType {
        AUTO,
        IN_MEMORY,
        REDIS,
        NONE
    }
}
