package com.uecesar.auth.filter;

import com.uecesar.auth.jwt.JwtProvider;
import com.uecesar.auth.security.AuthUserDetails;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.NonNull;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Filtro de seguridad que se ejecuta una vez por petición ({@link OncePerRequestFilter})
 * interceptando la cabecera HTTP {@code Authorization: Bearer <token>} para autenticar
 * peticiones en la aplicación.
 *
 * <p>Soporta dos modalidades de funcionamiento:</p>
 * <ol>
 *     <li>Si existe un bean {@link UserDetailsService}, carga los datos del usuario desde la base de datos.</li>
 *     <li>Si no existe un {@link UserDetailsService} (Resource Server ligero sin BD de usuarios),
 *         reconstruye la identidad del usuario directamente a partir del token JWT.</li>
 * </ol>
 */
@Slf4j
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtProvider jwtProvider;
    @Nullable
    private final UserDetailsService userDetailsService;

    /**
     * Procesa la cabecera de autorización, valida el token JWT y establece la autenticación
     * en el {@link SecurityContextHolder}.
     */
    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        final String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        final String jwt = authHeader.substring(7);

        try {
            if (jwtProvider.isTokenValid(jwt) && SecurityContextHolder.getContext().getAuthentication() == null) {
                String username = jwtProvider.getUsernameFromToken(jwt);

                if (username != null) {
                    UserDetails userDetails;

                    if (userDetailsService != null) {
                        try {
                            userDetails = userDetailsService.loadUserByUsername(username);
                        } catch (Exception e) {
                            log.warn("UserDetailsService no pudo cargar el usuario '{}', recurriendo a claims del token: {}", username, e.getMessage());
                            userDetails = buildUserDetailsFromToken(jwt, username);
                        }
                    } else {
                        userDetails = buildUserDetailsFromToken(jwt, username);
                    }

                    UsernamePasswordAuthenticationToken authToken = new UsernamePasswordAuthenticationToken(
                            userDetails,
                            null,
                            userDetails.getAuthorities()
                    );
                    authToken.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                    SecurityContextHolder.getContext().setAuthentication(authToken);
                    log.debug("Usuario autenticado exitosamente: {}", username);
                }
            }
        } catch (Exception e) {
            log.error("Excepción durante la autenticación JWT: {}", e.getMessage(), e);
        }

        filterChain.doFilter(request, response);
    }

    private UserDetails buildUserDetailsFromToken(String jwt, String username) {
        Long userId = jwtProvider.getUserIdFromToken(jwt);

        return new AuthUserDetails(
                userId,
                username,
                null,
                null,
                "",
                true
        );
    }
}
