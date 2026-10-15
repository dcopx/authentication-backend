package com.uecesar.auth.security;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.uecesar.auth.model.AuthUser;
import lombok.Getter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.Collections;

/**
 * Implementación de {@link UserDetails} de Spring Security para encapsular la información
 * de la identidad del usuario autenticado (ID, username, email, nombre y contraseña).
 */
@Getter
public class AuthUserDetails implements UserDetails {

    private final Long id;
    private final String username;
    private final String email;
    private final String fullName;

    @JsonIgnore
    private final String password;

    private final boolean isEnabled;

    public AuthUserDetails(Long id, String username, String email, String fullName,
                           String password, boolean isEnabled) {
        this.id = id;
        this.username = username;
        this.email = email;
        this.fullName = fullName;
        this.password = password;
        this.isEnabled = isEnabled;
    }

    /**
     * Construye un {@link AuthUserDetails} a partir de la entidad JPA {@link AuthUser}.
     *
     * @param user Entidad de usuario persistida.
     * @return Instancia inmutable de {@link AuthUserDetails}.
     */
    public static AuthUserDetails build(AuthUser user) {
        return new AuthUserDetails(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getNombreCompleto(),
                user.getPasswordHash(),
                Boolean.TRUE.equals(user.getHabilitado())
        );
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return Collections.emptyList();
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return isEnabled;
    }
}
