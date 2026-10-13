package com.uecesar.auth.jwt.blacklist;

/**
 * Interfaz para el manejo de listas negras de tokens JWT (revocación de sesiones por logout).
 * <p>Permite invalidar un token de forma inmediata sin esperar a que transcurra su tiempo
 * natural de expiración.</p>
 */
public interface TokenBlacklistService {

    /**
     * Invalida un token hasta que transcurra su tiempo de vida (TTL).
     *
     * @param token     Token JWT a invalidar.
     * @param ttlMillis Milisegundos restantes de validez del token para mantenerlo en lista negra.
     */
    void blacklist(String token, long ttlMillis);

    /**
     * Verifica si un token se encuentra revocado en la lista negra.
     *
     * @param token Token JWT a consultar.
     * @return {@code true} si el token fue revocado y su sesión fue cerrada; {@code false} en caso contrario.
     */
    boolean isBlacklisted(String token);
}
