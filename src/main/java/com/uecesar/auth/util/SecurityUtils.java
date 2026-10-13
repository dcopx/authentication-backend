package com.uecesar.auth.util;

import com.uecesar.auth.security.AuthUserDetails;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Optional;

/**
 * Utilidad estática para consultar de manera rápida y segura la información
 * del usuario autenticado en cualquier capa de la aplicación (Servicios, Controladores, Listeners).
 *
 * <p>Ejemplo de uso:</p>
 * <pre>{@code
 * String username = SecurityUtils.getCurrentUsername().orElse("anonimo");
 * Long userId = SecurityUtils.getCurrentUserId().orElse(null);
 * if (SecurityUtils.isAuthenticated()) {
 *     // Usuario logueado
 * }
 * }</pre>
 */
public final class SecurityUtils {

    private SecurityUtils() {
    }

    /**
     * Obtiene el objeto de autenticación actual desde el {@link SecurityContextHolder}.
     *
     * @return un {@link Optional} con la autenticación activa si el usuario está autenticado
     *         y no es un usuario anónimo, o un {@code Optional.empty()} en caso contrario.
     */
    public static Optional<Authentication> getAuthentication() {
        return Optional.ofNullable(SecurityContextHolder.getContext())
                .map(SecurityContext::getAuthentication)
                .filter(Authentication::isAuthenticated)
                .filter(auth -> !"anonymousUser".equals(auth.getPrincipal()));
    }

    /**
     * Obtiene el nombre de usuario (username / subject) autenticado en la petición actual.
     *
     * @return un {@link Optional} con el nombre de usuario autenticado, o vacío si no hay sesión.
     */
    public static Optional<String> getCurrentUsername() {
        return getAuthentication().map(Authentication::getName);
    }

    /**
     * Obtiene el identificador numérico (ID) del usuario autenticado actual,
     * extraído del principal de seguridad o del token JWT.
     *
     * @return un {@link Optional} con el ID numérico del usuario, o vacío si no se encuentra disponible.
     */
    public static Optional<Long> getCurrentUserId() {
        return getAuthentication()
                .map(Authentication::getPrincipal)
                .filter(AuthUserDetails.class::isInstance)
                .map(AuthUserDetails.class::cast)
                .map(AuthUserDetails::getId);
    }

    /**
     * Determina si existe una sesión de usuario válida y autenticada en el hilo actual.
     *
     * @return {@code true} si el usuario está autenticado activamente; {@code false} si es una petición pública o anónima.
     */
    public static boolean isAuthenticated() {
        return getAuthentication().isPresent();
    }
}
