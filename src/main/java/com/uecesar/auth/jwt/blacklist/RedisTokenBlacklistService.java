package com.uecesar.auth.jwt.blacklist;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.util.concurrent.TimeUnit;

/**
 * Implementación de lista negra distribuida respaldada por Redis (usando {@link StringRedisTemplate}).
 * <p>Persiste los tokens revocados con la clave {@code prefix + token} y un TTL en Redis igual al tiempo
 * restante de vida del token, liberando memoria automáticamente en el servidor Redis al expirar.</p>
 */
@Slf4j
@RequiredArgsConstructor
public class RedisTokenBlacklistService implements TokenBlacklistService {

    private final StringRedisTemplate redisTemplate;
    private final String prefix;

    /**
     * Persiste el token en Redis con un tiempo de vida (TTL) equivalente al tiempo restante del JWT.
     *
     * @param token     Token JWT a revocar.
     * @param ttlMillis Milisegundos restantes de vigencia del token.
     */
    @Override
    public void blacklist(String token, long ttlMillis) {
        if (ttlMillis <= 0) {
            return;
        }

        try {
            redisTemplate.opsForValue().set(
                    prefix + token,
                    "revoked",
                    ttlMillis,
                    TimeUnit.MILLISECONDS
            );
            log.info("Token añadido a Redis Blacklist. Clave: {}{}, expira en {} ms", prefix, token, ttlMillis);
        } catch (Exception e) {
            log.error("Error al persistir token en Redis Blacklist: {}", e.getMessage(), e);
        }
    }

    /**
     * Consulta si la clave correspondiente al token existe en Redis.
     *
     * @param token Token JWT a consultar.
     * @return {@code true} si la clave existe en Redis; {@code false} en caso contrario.
     */
    @Override
    public boolean isBlacklisted(String token) {
        try {
            Boolean exists = redisTemplate.hasKey(prefix + token);
            return Boolean.TRUE.equals(exists);
        } catch (Exception e) {
            log.error("Error al consultar Redis Blacklist para el token: {}", e.getMessage(), e);
            return false;
        }
    }
}
