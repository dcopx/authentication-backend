package com.uecesar.auth.jwt.blacklist;

import lombok.extern.slf4j.Slf4j;

/**
 * Implementación nula de lista negra utilizada cuando la funcionalidad de revocación
 * se encuentra explícitamente desactivada ({@code auth.blacklist.type=NONE} o {@code auth.blacklist.enabled=false}).
 */
@Slf4j
public class NoOpTokenBlacklistService implements TokenBlacklistService {

    /**
     * No realiza ninguna acción ya que la lista negra está inactiva.
     *
     * @param token     Token JWT a ignorar.
     * @param ttlMillis Milisegundos ignorados.
     */
    @Override
    public void blacklist(String token, long ttlMillis) {
        log.debug("Blacklist deshabilitada. No se almacenó el token revocado.");
    }

    /**
     * Siempre retorna {@code false}, indicando que ningún token está en lista negra.
     *
     * @param token Token JWT consultado.
     * @return siempre {@code false}.
     */
    @Override
    public boolean isBlacklisted(String token) {
        return false;
    }
}
