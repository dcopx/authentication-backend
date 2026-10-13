package com.uecesar.auth.service;

import com.uecesar.auth.dto.*;
import com.uecesar.auth.jwt.JwtProvider;
import com.uecesar.auth.model.AuthRefreshToken;
import com.uecesar.auth.model.AuthUser;
import com.uecesar.auth.repository.AuthUserRepository;
import com.uecesar.auth.security.AuthUserDetails;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;

/**
 * Servicio principal que coordina el flujo de autenticación:
 * inicio de sesión, renovación de tokens por Refresh Token, cierre de sesión y consulta de perfil.
 */
@Slf4j
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtProvider jwtProvider;
    private final RefreshTokenService refreshTokenService;
    private final AuthUserRepository userRepository;

    /**
     * Autentica las credenciales del usuario y genera un par de tokens (Access Token JWT y Refresh Token).
     *
     * @param request Datos del formulario de login (nombre de usuario o email y contraseña plana).
     * @return {@link LoginResponse} que contiene el token JWT, el refresh token y datos básicos del usuario.
     * @throws org.springframework.security.core.AuthenticationException si las credenciales son incorrectas o el usuario está inactivo.
     */
    @Transactional
    public LoginResponse login(LoginRequest request) {
        log.info("Intento de inicio de sesión para el usuario: {}", request.getUsername());

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        Object principal = authentication.getPrincipal();
        Long userId = null;
        String email = null;
        String username = authentication.getName();

        if (principal instanceof AuthUserDetails userDetails) {
            userId = userDetails.getId();
            email = userDetails.getEmail();
            username = userDetails.getUsername();
        }

        String accessToken = jwtProvider.generateToken(username, userId);
        AuthRefreshToken refreshToken = refreshTokenService.createRefreshToken(username);

        return LoginResponse.builder()
                .token(accessToken)
                .refreshToken(refreshToken.getToken())
                .tokenType("Bearer")
                .userId(userId)
                .username(username)
                .email(email)
                .build();
    }

    /**
     * Emite un nuevo token de acceso a partir de un Refresh Token válido y no expirado.
     *
     * @param request Petición con la cadena del Refresh Token a canjear.
     * @return {@link TokenRefreshResponse} con el nuevo token de acceso.
     * @throws IllegalArgumentException si el refresh token no existe en base de datos.
     * @throws IllegalStateException    si el refresh token ya expiró.
     */
    @Transactional
    public TokenRefreshResponse refreshToken(TokenRefreshRequest request) {
        String token = request.getRefreshToken();

        return refreshTokenService.findByToken(token)
                .map(refreshTokenService::verifyExpiration)
                .map(AuthRefreshToken::getUser)
                .map(user -> {
                    String newAccessToken = jwtProvider.generateToken(user.getUsername(), user.getId());

                    return TokenRefreshResponse.builder()
                            .accessToken(newAccessToken)
                            .refreshToken(token)
                            .tokenType("Bearer")
                            .build();
                })
                .orElseThrow(() -> new IllegalArgumentException("Refresh token no encontrado o no válido"));
    }

    /**
     * Cierra la sesión activa:
     * <ol>
     *     <li>Invalida el token JWT agregándolo a la lista negra (Redis o memoria) por el tiempo restante de vida.</li>
     *     <li>Elimina los refresh tokens asociados al usuario de la base de datos para impedir renovaciones posteriores.</li>
     * </ol>
     *
     * @param authHeader Cabecera HTTP Authorization completa (ej. {@code "Bearer eyJhbGciOi..."}).
     */
    @Transactional
    public void logout(String authHeader) {
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return;
        }

        String token = authHeader.substring(7);

        // 1. Invalidar token en la lista negra (Redis o memoria)
        jwtProvider.invalidateToken(token);

        // 2. Extraer username o userId para eliminar refresh tokens en BD
        try {
            Long userId = jwtProvider.getUserIdFromToken(token);
            if (userId != null) {
                refreshTokenService.deleteByUserId(userId);
            } else {
                String username = jwtProvider.getUsernameFromToken(token);
                if (username != null) {
                    userRepository.findByUsername(username).ifPresent(u -> refreshTokenService.deleteByUserId(u.getId()));
                }
            }
            log.info("Logout completado exitosamente para el token provisto.");
        } catch (Exception e) {
            log.warn("Error al limpiar refresh tokens durante el logout: {}", e.getMessage());
        }
    }

    /**
     * Obtiene los datos del perfil del usuario actualmente autenticado en el contexto de seguridad.
     *
     * @return {@link UserSummaryResponse} con los datos del usuario (id, username, email, nombre, estado).
     * @throws IllegalStateException si no hay una autenticación válida en la sesión.
     */
    @Transactional(readOnly = true)
    public UserSummaryResponse getCurrentUser() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            throw new IllegalStateException("No hay un usuario autenticado en la sesión");
        }

        String username = auth.getName();
        AuthUser user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado en base de datos: " + username));

        return UserSummaryResponse.builder()
                .userId(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .fullName(user.getNombreCompleto())
                .isActive(user.getEstaActivo())
                .build();
    }
}
