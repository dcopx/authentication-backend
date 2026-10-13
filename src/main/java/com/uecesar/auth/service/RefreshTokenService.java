package com.uecesar.auth.service;

import com.uecesar.auth.config.properties.JwtProperties;
import com.uecesar.auth.model.AuthRefreshToken;
import com.uecesar.auth.model.AuthUser;
import com.uecesar.auth.repository.AuthRefreshTokenRepository;
import com.uecesar.auth.repository.AuthUserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/**
 * Servicio encargado de la gestión del ciclo de vida de los Refresh Tokens:
 * generación, consulta, verificación de expiración y eliminación por usuario.
 */
@Slf4j
@RequiredArgsConstructor
public class RefreshTokenService {

    private final AuthRefreshTokenRepository refreshTokenRepository;
    private final AuthUserRepository userRepository;
    private final JwtProperties jwtProperties;

    /**
     * Busca un refresh token en la base de datos por su valor alfanumérico.
     *
     * @param token Cadena del token de refresco.
     * @return un {@link Optional} con el token encontrado o vacío si no existe.
     */
    public Optional<AuthRefreshToken> findByToken(String token) {
        return refreshTokenRepository.findByToken(token);
    }

    /**
     * Crea o actualiza el Refresh Token para el usuario indicado, calculando su
     * fecha de expiración a partir de la propiedad {@code jwt.refreshExpirationMs}.
     *
     * @param usernameOrEmail Nombre de usuario o correo electrónico del titular.
     * @return {@link AuthRefreshToken} persistido con nuevo UUID y fecha de vencimiento.
     * @throws IllegalArgumentException si el usuario no existe en la base de datos.
     */
    @Transactional
    public AuthRefreshToken createRefreshToken(String usernameOrEmail) {
        AuthUser user = userRepository.findByUsernameOrEmail(usernameOrEmail, usernameOrEmail)
                .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado: " + usernameOrEmail));

        // Reutilizar o crear registro de token para el usuario
        AuthRefreshToken refreshToken = refreshTokenRepository.findByUser_Id(user.getId())
                .orElse(AuthRefreshToken.builder().user(user).build());

        refreshToken.setToken(UUID.randomUUID().toString());
        refreshToken.setExpiryDate(Instant.now().plusMillis(jwtProperties.getRefreshExpirationMs()));

        return refreshTokenRepository.save(refreshToken);
    }

    /**
     * Comprueba si el token de refresco provisto ha expirado.
     * <p>Si ha expirado, lo elimina de la base de datos y lanza una excepción.</p>
     *
     * @param token Objeto {@link AuthRefreshToken} a verificar.
     * @return El mismo objeto {@link AuthRefreshToken} si sigue siendo válido.
     * @throws IllegalStateException si el token ha expirado.
     */
    public AuthRefreshToken verifyExpiration(AuthRefreshToken token) {
        if (token.getExpiryDate().isBefore(Instant.now())) {
            refreshTokenRepository.delete(token);
            throw new IllegalStateException("El refresh token ha expirado. Por favor, vuelva a iniciar sesión.");
        }
        return token;
    }

    /**
     * Elimina todos los tokens de refresco asociados al ID de un usuario (usado en logout).
     *
     * @param userId Identificador numérico del usuario.
     * @return Número de registros eliminados.
     */
    @Transactional
    public int deleteByUserId(Long userId) {
        return refreshTokenRepository.deleteByUser_Id(userId);
    }
}
