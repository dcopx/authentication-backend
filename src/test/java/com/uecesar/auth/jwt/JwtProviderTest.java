package com.uecesar.auth.jwt;

import com.uecesar.auth.config.properties.JwtProperties;
import com.uecesar.auth.jwt.blacklist.InMemoryTokenBlacklistService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class JwtProviderTest {

    private JwtProvider jwtProvider;
    private InMemoryTokenBlacklistService blacklistService;

    @BeforeEach
    void setUp() {
        JwtProperties properties = new JwtProperties();
        properties.setSecret("my-very-secure-test-secret-key-that-is-at-least-64-characters-long-for-hmac512!");
        properties.setExpirationMs(10000L); // 10 segundos
        properties.setIssuer("test-issuer");

        blacklistService = new InMemoryTokenBlacklistService();
        jwtProvider = new JwtProvider(properties, blacklistService);
    }

    @Test
    void shouldGenerateAndValidateTokenSuccessfully() {
        String token = jwtProvider.generateToken("cesar", 100L);

        assertNotNull(token);
        assertTrue(jwtProvider.isTokenValid(token));
        assertEquals("cesar", jwtProvider.getUsernameFromToken(token));
        assertEquals(100L, jwtProvider.getUserIdFromToken(token));
    }

    @Test
    void shouldInvalidateTokenWhenBlacklisted() {
        String token = jwtProvider.generateToken("cesar", 100L);

        assertTrue(jwtProvider.isTokenValid(token));

        jwtProvider.invalidateToken(token);

        assertFalse(jwtProvider.isTokenValid(token), "El token no debe ser válido tras la revocación (blacklist)");
    }
}
