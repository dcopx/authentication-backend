package com.uecesar.auth.service;

import com.uecesar.auth.model.AuthUser;
import com.uecesar.auth.repository.AuthUserRepository;
import com.uecesar.auth.security.AuthUserDetails;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.transaction.annotation.Transactional;

/**
 * Implementación predeterminada de {@link UserDetailsService} de Spring Security.
 * Carga el usuario desde la base de datos a través de {@link AuthUserRepository}
 * permitiendo autenticación tanto por nombre de usuario como por correo electrónico.
 */
@RequiredArgsConstructor
public class AuthUserDetailsService implements UserDetailsService {

    private final AuthUserRepository userRepository;

    /**
     * Localiza el usuario en la base de datos comparando por username o por email.
     *
     * @param usernameOrEmail Nombre de usuario o dirección de correo electrónico.
     * @return {@link UserDetails} con los datos y permisos del usuario.
     * @throws UsernameNotFoundException si el usuario no existe en la base de datos.
     */
    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String usernameOrEmail) throws UsernameNotFoundException {
        AuthUser user = userRepository.findByUsernameOrEmail(usernameOrEmail, usernameOrEmail)
                .orElseThrow(() -> new UsernameNotFoundException("Usuario no encontrado con: " + usernameOrEmail));

        return AuthUserDetails.build(user);
    }
}
