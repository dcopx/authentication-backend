package com.uecesar.auth.config;

import com.uecesar.auth.jwt.JwtProvider;
import com.uecesar.auth.jwt.blacklist.InMemoryTokenBlacklistService;
import com.uecesar.auth.jwt.blacklist.TokenBlacklistService;
import com.uecesar.auth.repository.AuthRefreshTokenRepository;
import com.uecesar.auth.repository.AuthUserRepository;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.autoconfigure.web.servlet.WebMvcAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;

class AuthAutoConfigurationTest {

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    WebMvcAutoConfiguration.class,
                    SecurityAutoConfiguration.class,
                    SecurityFilterAutoConfiguration.class,
                    AuthAutoConfiguration.class
            ))
            .withBean(AuthUserRepository.class, () -> Mockito.mock(AuthUserRepository.class))
            .withBean(AuthRefreshTokenRepository.class, () -> Mockito.mock(AuthRefreshTokenRepository.class));



    @Test
    void shouldLoadDefaultBeansWhenNoCustomBeansProvided() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(PasswordEncoder.class);
            assertThat(context).hasSingleBean(TokenBlacklistService.class);
            assertThat(context).hasSingleBean(InMemoryTokenBlacklistService.class);
            assertThat(context).hasSingleBean(JwtProvider.class);
        });
    }

    @Test
    void shouldPickUpStarterPropertiesFromEnvironment() {
        contextRunner
                .withPropertyValues(
                        "auth.jwt.secret=modern-starter-secret-configured-properly-in-application-yml-1234567890",
                        "auth.jwt.expiration-ms=1800000"
                )
                .run(context -> {
                    assertThat(context).hasSingleBean(JwtProvider.class);
                    JwtProvider jwtProvider = context.getBean(JwtProvider.class);
                    String token = jwtProvider.generateTokenFromUsername("testuser");
                    assertThat(jwtProvider.getUsernameFromToken(token)).isEqualTo("testuser");
                });
    }

    @Test
    void shouldPickUpVaultPropertiesFromEnvironment() {
        contextRunner
                .withPropertyValues(
                        "jwt.secret=vault-environment-secret-with-sufficient-length-1234567890",
                        "jwt.expiration.ms=1800000"
                )
                .run(context -> {
                    assertThat(context).hasSingleBean(JwtProvider.class);
                    JwtProvider jwtProvider = context.getBean(JwtProvider.class);
                    String token = jwtProvider.generateTokenFromUsername("testuser");
                    assertThat(jwtProvider.getUsernameFromToken(token)).isEqualTo("testuser");
                });
    }
}
