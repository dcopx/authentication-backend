package com.uecesar.auth.jwt;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.uecesar.auth.config.properties.JwtProperties;
import com.uecesar.auth.jwt.blacklist.TokenBlacklistService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UserDetails;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

/**
 * Componente principal para la creación, lectura, validación y revocación
 * de tokens JWT utilizando el algoritmo de firma HMAC512.
 */
@Slf4j
@RequiredArgsConstructor
public class JwtProvider {

    private final JwtProperties properties;
    private final TokenBlacklistService blacklistService;

    private static final String CLAIM_USER_ID = "userId";

    private Algorithm getAlgorithm() {
        return Algorithm.HMAC512(properties.getSecret());
    }

    /**
     * Genera un token JWT a partir de un objeto {@link UserDetails} y un identificador numérico opcional.
     *
     * @param userDetails Objeto que contiene los datos del usuario autenticado.
     * @param userId      Identificador único numérico (ID) del usuario en base de datos (puede ser null).
     * @return Cadena de texto compacta que representa el token JWT firmado.
     */
    public String generateToken(UserDetails userDetails, Long userId) {
        return generateToken(userDetails.getUsername(), userId);
    }

    /**
     * Genera un token JWT completo con nombre de usuario e ID numérico.
     *
     * @param username Nombre de usuario único (se almacena en el claim estándar {@code sub}).
     * @param userId   ID numérico del usuario para auditoría o consultas rápidas (claim {@code userId}).
     * @return Token JWT firmado digitalmente con HMAC512.
     */
    public String generateToken(String username, Long userId) {
        Instant now = Instant.now();
        Instant expiration = now.plus(properties.getExpirationMs(), ChronoUnit.MILLIS);

        var builder = JWT.create()
                .withIssuer(properties.getIssuer())
                .withSubject(username)
                .withIssuedAt(now)
                .withExpiresAt(expiration);

        if (userId != null) {
            builder.withClaim(CLAIM_USER_ID, userId);
        }

        return builder.sign(getAlgorithm());
    }

    /**
     * Genera un token JWT simple conteniendo únicamente el nombre de usuario (subject).
     *
     * @param username Nombre del usuario.
     * @return Token JWT firmado.
     */
    public String generateTokenFromUsername(String username) {
        return generateToken(username, null);
    }

    /**
     * Extrae el nombre de usuario (subject) contenido dentro del token JWT.
     *
     * @param token Cadena del token JWT.
     * @return El nombre de usuario (subject).
     * @throws JWTVerificationException si el token está corrupto o la firma es inválida.
     */
    public String getUsernameFromToken(String token) {
        DecodedJWT decodedJWT = verifyToken(token);
        return decodedJWT.getSubject();
    }

    /**
     * Extrae el ID numérico del usuario registrado en el claim {@code userId}.
     *
     * @param token Cadena del token JWT.
     * @return El ID del usuario si está presente, o {@code null} si no fue incluido.
     */
    public Long getUserIdFromToken(String token) {
        try {
            DecodedJWT decodedJWT = verifyToken(token);
            return decodedJWT.getClaim(CLAIM_USER_ID).asLong();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Verifica la validez integral del token:
     * <ul>
     *     <li>Que la firma digital HMAC512 coincida con el secreto configurado.</li>
     *     <li>Que la fecha de expiración no haya sido superada.</li>
     *     <li>Que el token no haya sido revocado en la lista negra (Redis o memoria).</li>
     * </ul>
     *
     * @param token Cadena del token JWT a evaluar.
     * @return {@code true} si el token es válido y está vigente; {@code false} en caso contrario.
     */
    public boolean isTokenValid(String token) {
        if (blacklistService.isBlacklisted(token)) {
            log.warn("Token rechazado: se encuentra en la lista negra (sesión cerrada)");
            return false;
        }

        try {
            DecodedJWT decodedJWT = verifyToken(token);
            Instant expiresAt = decodedJWT.getExpiresAtAsInstant();
            return expiresAt != null && expiresAt.isAfter(Instant.now());
        } catch (JWTVerificationException e) {
            log.error("Token JWT inválido o corrupto: {}", e.getMessage());
            return false;
        }
    }

    /**
     * Verifica la validez del token y comprueba adicionalmente que el subject coincida
     * con el nombre del usuario especificado en {@link UserDetails}.
     *
     * @param token       Token JWT.
     * @param userDetails Objeto de usuario con el que se contrastará el subject.
     * @return {@code true} si el token es válido y pertenece al usuario; {@code false} de lo contrario.
     */
    public boolean isTokenValid(String token, UserDetails userDetails) {
        if (!isTokenValid(token)) {
            return false;
        }
        String username = getUsernameFromToken(token);
        return username != null && username.equals(userDetails.getUsername());
    }

    /**
     * Revoca un token JWT agregándolo a la lista negra (Redis o Memoria).
     * <p>El token permanecerá revocado automáticamente hasta que transcurra su tiempo
     * natural de expiración (TTL dinámico).</p>
     *
     * @param token Token JWT a revocar.
     */
    public void invalidateToken(String token) {
        try {
            DecodedJWT decodedJWT = verifyToken(token);
            Instant expiresAt = decodedJWT.getExpiresAtAsInstant();
            if (expiresAt != null) {
                long ttlMillis = Duration.between(Instant.now(), expiresAt).toMillis();
                if (ttlMillis > 0) {
                    blacklistService.blacklist(token, ttlMillis);
                }
            }
        } catch (JWTVerificationException e) {
            log.error("No se pudo invalidar el token porque su firma o formato no es válido: {}", e.getMessage());
        }
    }

    /**
     * Decodifica y verifica criptográficamente el token contra el algoritmo y emisor esperados.
     *
     * @param token Cadena del token JWT.
     * @return Objeto {@link DecodedJWT} con los claims accesibles.
     * @throws JWTVerificationException si la verificación criptográfica falla.
     */
    public DecodedJWT verifyToken(String token) {
        JWTVerifier verifier = JWT.require(getAlgorithm())
                .withIssuer(properties.getIssuer())
                .build();
        return verifier.verify(token);
    }
}
