package com.uecesar.auth.util;

import org.springframework.data.domain.AuditorAware;

import java.util.Optional;

/**
 * Proveedor de auditoría para Spring Data JPA (anotaciones {@code @CreatedBy} y {@code @LastModifiedBy}).
 * <p>Resuelve automáticamente el nombre del usuario autenticado en la petición actual.
 * Si la petición es anónima o proviene de un proceso en segundo plano, retorna un valor predeterminado (ej. "sistema").</p>
 */
public class SecurityAuditorAware implements AuditorAware<String> {

    private final String defaultAuditor;

    /**
     * Constructor por defecto. Utiliza {@code "sistema"} como auditor cuando no hay sesión.
     */
    public SecurityAuditorAware() {
        this("sistema");
    }

    /**
     * Constructor con auditor predeterminado configurable.
     *
     * @param defaultAuditor Nombre a registrar cuando no haya un usuario autenticado.
     */
    public SecurityAuditorAware(String defaultAuditor) {
        this.defaultAuditor = defaultAuditor;
    }

    /**
     * Obtiene el auditor actual para asignar en entidades JPA auditables.
     *
     * @return un {@link Optional} con el nombre de usuario autenticado o el auditor por defecto.
     */
    @Override
    public Optional<String> getCurrentAuditor() {
        return Optional.of(SecurityUtils.getCurrentUsername().orElse(defaultAuditor));
    }
}
