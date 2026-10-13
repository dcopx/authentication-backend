package com.uecesar.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.uecesar.auth.dto.LoginRequest;
import com.uecesar.auth.dto.TokenRefreshRequest;
import com.uecesar.auth.model.AuthUser;
import com.uecesar.auth.repository.AuthUserRepository;
import com.uecesar.test.TestApplication;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = TestApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(locations = "classpath:application-test.properties")
class AuthIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuthUserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        userRepository.deleteAll();

        // Crear usuario de prueba
        AuthUser testUser = AuthUser.builder()
                .username("cesar")
                .email("cesar@example.com")
                .nombreCompleto("Cesar Developer")
                .passwordHash(passwordEncoder.encode("password123"))
                .estaActivo(true)
                .build();

        userRepository.save(testUser);
    }

    @Test
    void shouldCompleteFullAuthenticationLifecycle() throws Exception {
        // =====================================================================
        // 1. LOGIN EXITOSO
        // =====================================================================
        LoginRequest loginRequest = LoginRequest.builder()
                .username("cesar")
                .password("password123")
                .build();

        MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value(200))
                .andExpect(jsonPath("$.data.token").isNotEmpty())
                .andExpect(jsonPath("$.data.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.data.username").value("cesar"))
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String accessToken = loginJson.get("data").get("token").asText();
        String refreshToken = loginJson.get("data").get("refreshToken").asText();

        assertThat(accessToken).isNotBlank();
        assertThat(refreshToken).isNotBlank();

        // =====================================================================
        // 2. ACCESO A ENDPOINT PROTEGIDO (/api/v1/auth/me) CON TOKEN VÁLIDO
        // =====================================================================
        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value("cesar"))
                .andExpect(jsonPath("$.data.email").value("cesar@example.com"));

        // =====================================================================
        // 3. REFRESH TOKEN (RENOVAR TOKEN DE ACCESO)
        // =====================================================================
        TokenRefreshRequest refreshRequest = TokenRefreshRequest.builder()
                .refreshToken(refreshToken)
                .build();

        MvcResult refreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(refreshRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andReturn();

        JsonNode refreshJson = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String newAccessToken = refreshJson.get("data").get("accessToken").asText();
        assertThat(newAccessToken).isNotBlank();

        // =====================================================================
        // 4. LOGOUT (REVOCACIÓN DEL TOKEN EN LISTA NEGRA)
        // =====================================================================
        mockMvc.perform(post("/api/v1/auth/logout")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("logged_out"));

        // =====================================================================
        // 5. INTENTAR ACCEDER CON EL TOKEN REVOCADO (DEBE DAR 401 UNAUTHORIZED)
        // =====================================================================
        mockMvc.perform(get("/api/v1/auth/me")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void shouldRejectLoginWithInvalidPassword() throws Exception {
        LoginRequest badLogin = LoginRequest.builder()
                .username("cesar")
                .password("wrongpassword")
                .build();

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(badLogin)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldRejectAccessWithoutToken() throws Exception {
        mockMvc.perform(get("/api/v1/auth/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
    }
}
