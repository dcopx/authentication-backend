package com.uecesar.auth.jwt.blacklist;

import lombok.extern.slf4j.Slf4j;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Implementación de lista negra en memoria local respaldada por un {@link ConcurrentHashMap}.
 * <p>Adecuada para entornos de desarrollo o aplicaciones monolíticas que no disponen de una
 * instancia de Redis. Incluye un hilo demonio que limpia periódicamente tokens expirados.</p>
 */
@Slf4j
public class InMemoryTokenBlacklistService implements TokenBlacklistService, AutoCloseable {

    private final Map<String, Instant> blacklist = new ConcurrentHashMap<>();
    private final ScheduledExecutorService cleanupExecutor;

    /**
     * Inicializa el servicio en memoria y programa una tarea periódica de limpieza de tokens cada 10 minutos.
     */
    public InMemoryTokenBlacklistService() {
        this.cleanupExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "auth-blacklist-cleanup");
            t.setDaemon(true);
            return t;
        });

        // Limpieza periódica de tokens expirados cada 10 minutos
        this.cleanupExecutor.scheduleAtFixedRate(this::cleanupExpiredTokens, 10, 10, TimeUnit.MINUTES);
    }

    /**
     * Agrega el token al mapa en memoria con su fecha límite de expiración calculada.
     *
     * @param token     Token JWT a invalidar.
     * @param ttlMillis Milisegundos restantes de validez del token.
     */
    @Override
    public void blacklist(String token, long ttlMillis) {
        if (ttlMillis <= 0) {
            return;
        }
        Instant expiresAt = Instant.now().plusMillis(ttlMillis);
        blacklist.put(token, expiresAt);
        log.info("Token añadido a Blacklist en Memoria. Expira en {} ms (Tokens en lista: {})", ttlMillis, blacklist.size());
    }

    /**
     * Consulta si el token está en el mapa y no ha superado su fecha de expiración.
     *
     * @param token Token JWT a consultar.
     * @return {@code true} si el token está revocado; {@code false} de lo contrario.
     */
    @Override
    public boolean isBlacklisted(String token) {
        Instant expiresAt = blacklist.get(token);
        if (expiresAt == null) {
            return false;
        }

        if (Instant.now().isAfter(expiresAt)) {
            blacklist.remove(token);
            return false;
        }

        return true;
    }

    private void cleanupExpiredTokens() {
        try {
            Instant now = Instant.now();
            blacklist.entrySet().removeIf(entry -> now.isAfter(entry.getValue()));
            log.debug("Limpieza de tokens expirados en memoria completada. Tokens restantes: {}", blacklist.size());
        } catch (Exception e) {
            log.error("Error durante la limpieza de tokens en memoria: {}", e.getMessage());
        }
    }

    /**
     * Cierra ordenadamente el planificador de limpieza en segundo plano al detenerse el contexto de Spring.
     */
    @Override
    public void close() {
        log.debug("Deteniendo planificador de limpieza de tokens en memoria...");
        cleanupExecutor.shutdown();
        try {
            if (!cleanupExecutor.awaitTermination(2, TimeUnit.SECONDS)) {
                cleanupExecutor.shutdownNow();
            }
        } catch (InterruptedException e) {
            cleanupExecutor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
