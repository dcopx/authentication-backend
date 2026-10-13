package com.uecesar.auth.config;

import com.uecesar.auth.config.properties.AuthProperties;
import com.uecesar.auth.config.properties.BlacklistProperties;
import com.uecesar.auth.config.properties.JwtProperties;
import com.uecesar.auth.controller.AuthController;
import com.uecesar.auth.filter.JwtAuthenticationFilter;
import com.uecesar.auth.filter.RateLimitingFilter;
import com.uecesar.auth.handler.AuthAccessDeniedHandler;
import com.uecesar.auth.handler.AuthEntryPointJwt;
import com.uecesar.auth.jwt.JwtProvider;
import com.uecesar.auth.jwt.blacklist.InMemoryTokenBlacklistService;
import com.uecesar.auth.jwt.blacklist.NoOpTokenBlacklistService;
import com.uecesar.auth.jwt.blacklist.RedisTokenBlacklistService;
import com.uecesar.auth.jwt.blacklist.TokenBlacklistService;
import com.uecesar.auth.repository.AuthRefreshTokenRepository;
import com.uecesar.auth.repository.AuthUserRepository;
import com.uecesar.auth.service.AuthService;
import com.uecesar.auth.service.AuthUserDetailsService;
import com.uecesar.auth.service.RefreshTokenService;
import com.uecesar.auth.util.SecurityAuditorAware;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.data.jpa.JpaRepositoriesAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.data.domain.AuditorAware;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Clase principal de Auto-Configuración de Spring Boot para el módulo de autenticación.
 * <p>Inicializa de forma condicional todos los beans de seguridad, filtros, proveedores JWT,
 * soporte de lista negra (Redis o Memoria) y controladores REST.</p>
 */
@Slf4j
@AutoConfiguration(before = JpaRepositoriesAutoConfiguration.class)
@AutoConfigurationPackage(basePackages = "com.uecesar.auth")
@EnableConfigurationProperties(AuthProperties.class)
@EnableWebSecurity
@EnableMethodSecurity
@ConditionalOnProperty(prefix = "auth", name = "enabled", havingValue = "true", matchIfMissing = true)
public class AuthAutoConfiguration {

    // =========================================================================
    // 1. Password Encoder
    // =========================================================================

    /**
     * Registra el codificador de contraseñas {@link BCryptPasswordEncoder}.
     * Puede ser reemplazado por cualquier bean {@link PasswordEncoder} en la aplicación anfitriona.
     *
     * @return instancia de {@link PasswordEncoder}.
     */
    @Bean
    @ConditionalOnMissingBean(PasswordEncoder.class)
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // =========================================================================
    // 2. Token Blacklist Service (Clases anidadas para evitar TypeNotPresentException)
    // =========================================================================

    /**
     * Configuración condicional para Redis: sólo se evalúa si la clase StringRedisTemplate existe en el classpath.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    static class RedisBlacklistConfiguration {

        @Bean
        @ConditionalOnBean(StringRedisTemplate.class)
        @ConditionalOnMissingBean(TokenBlacklistService.class)
        public TokenBlacklistService redisTokenBlacklistService(AuthProperties properties,
                                                               StringRedisTemplate redisTemplate) {
            BlacklistProperties blacklist = properties.getBlacklist();

            if (!blacklist.isEnabled() || blacklist.getType() == BlacklistProperties.StorageType.NONE) {
                log.info("Auth Starter: Blacklist deshabilitada.");
                return new NoOpTokenBlacklistService();
            }

            if (blacklist.getType() == BlacklistProperties.StorageType.IN_MEMORY) {
                log.info("Auth Starter: Blacklist forzada a memoria local.");
                return new InMemoryTokenBlacklistService();
            }

            log.info("Auth Starter: Activando Blacklist distribuida en Redis (prefijo: '{}')", blacklist.getPrefix());
            return new RedisTokenBlacklistService(redisTemplate, blacklist.getPrefix());
        }
    }

    /**
     * Configuración de respaldo (fallback): si no se cargó el bean de Redis, provee lista en memoria o no-op.
     */
    @Configuration(proxyBeanMethods = false)
    static class FallbackBlacklistConfiguration {

        @Bean
        @ConditionalOnMissingBean(TokenBlacklistService.class)
        public TokenBlacklistService fallbackTokenBlacklistService(AuthProperties properties) {
            BlacklistProperties blacklist = properties.getBlacklist();

            if (!blacklist.isEnabled() || blacklist.getType() == BlacklistProperties.StorageType.NONE) {
                log.info("Auth Starter: Blacklist deshabilitada.");
                return new NoOpTokenBlacklistService();
            }

            if (blacklist.getType() == BlacklistProperties.StorageType.REDIS) {
                throw new IllegalStateException("Se configuró 'auth.blacklist.type=REDIS' pero la librería Spring Data Redis o el bean 'StringRedisTemplate' no están disponibles.");
            }

            log.info("Auth Starter: Utilizando Blacklist en memoria local (ConcurrentHashMap con limpieza por TTL).");
            return new InMemoryTokenBlacklistService();
        }
    }

    // =========================================================================
    // 3. JWT Provider (con compatibilidad de propiedades directas de boleto-backend)
    // =========================================================================

    /**
     * Registra el componente {@link JwtProvider}.
     * Resuelve los valores de configuración de JWT con soporte retrocompatible:
     * prioriza {@code auth.jwt.*} pero recurre automáticamente a {@code jwt.secret},
     * {@code jwt.expiration.ms} y {@code jwt.refresh.expiration.ms} si están definidos en el entorno
     * (por ejemplo, provenientes de HashiCorp Vault o del application.properties original).
     *
     * @param properties       Propiedades mapeadas {@link AuthProperties}.
     * @param env              Entorno de Spring para consultar variables y secretos inyectados.
     * @param blacklistService Servicio de lista negra activo.
     * @return Instancia configurada de {@link JwtProvider}.
     */
    @Bean
    @ConditionalOnMissingBean(JwtProvider.class)
    public JwtProvider jwtProvider(AuthProperties properties,
                                   Environment env,
                                   TokenBlacklistService blacklistService) {
        JwtProperties jwtProps = properties.getJwt();

        // Resolución de propiedades externas directas o desde HashiCorp Vault (ej. jwt.secret)
        String externalSecret = env.getProperty("jwt.secret");
        if (externalSecret != null && !externalSecret.isBlank()) {
            jwtProps.setSecret(externalSecret);
        }

        String externalExp = env.getProperty("jwt.expiration.ms");
        if (externalExp != null && !externalExp.isBlank()) {
            try {
                jwtProps.setExpirationMs(Long.parseLong(externalExp.trim()));
            } catch (NumberFormatException ignored) {
            }
        }

        String externalRefreshExp = env.getProperty("jwt.refresh.expiration.ms");
        if (externalRefreshExp != null && !externalRefreshExp.isBlank()) {
            try {
                jwtProps.setRefreshExpirationMs(Long.parseLong(externalRefreshExp.trim()));
            } catch (NumberFormatException ignored) {
            }
        }

        if (jwtProps.getSecret() != null && jwtProps.getSecret().startsWith("default-insecure-secret")) {
            log.warn("=========================================================================================");
            log.warn("⚠️  ALERTA DE SEGURIDAD: Se está utilizando la clave JWT secreta por defecto.");
            log.warn("   Para entornos de producción, configure 'auth.jwt.secret' o 'jwt.secret' en");
            log.warn("   su application.properties, Vault o variable de entorno.");
            log.warn("=========================================================================================");
        }

        return new JwtProvider(jwtProps, blacklistService);
    }

    // =========================================================================
    // 4. Handlers de Seguridad (401 y 403)
    // =========================================================================

    /**
     * Handler de autenticación fallida (HTTP 401). Devuelve una respuesta JSON estandarizada con {@link com.uecesar.auth.dto.ApiResponse}.
     *
     * @param objectMapperProvider Proveedor opcional de {@link ObjectMapper}.
     * @return bean {@link AuthEntryPointJwt}.
     */
    @Bean
    @ConditionalOnMissingBean(AuthEntryPointJwt.class)
    public AuthEntryPointJwt authEntryPointJwt(ObjectProvider<ObjectMapper> objectMapperProvider) {
        return new AuthEntryPointJwt(objectMapperProvider.getIfAvailable());
    }

    /**
     * Handler de acceso denegado (HTTP 403). Devuelve una respuesta JSON estandarizada con {@link com.uecesar.auth.dto.ApiResponse}.
     *
     * @param objectMapperProvider Proveedor opcional de {@link ObjectMapper}.
     * @return bean {@link AuthAccessDeniedHandler}.
     */
    @Bean
    @ConditionalOnMissingBean(AuthAccessDeniedHandler.class)
    public AuthAccessDeniedHandler authAccessDeniedHandler(ObjectProvider<ObjectMapper> objectMapperProvider) {
        return new AuthAccessDeniedHandler(objectMapperProvider.getIfAvailable());
    }

    // =========================================================================
    // 5. Filtro de Autenticación JWT
    // =========================================================================

    /**
     * Registra el filtro HTTP que intercepta cabeceras {@code Authorization: Bearer <token>}
     * y autentica al usuario en el contexto de Spring Security.
     *
     * @param jwtProvider        Componente de validación de tokens.
     * @param userDetailsService Proveedor opcional de {@link UserDetailsService}.
     * @return bean {@link JwtAuthenticationFilter}.
     */
    @Bean
    @ConditionalOnMissingBean(JwtAuthenticationFilter.class)
    public JwtAuthenticationFilter jwtAuthenticationFilter(JwtProvider jwtProvider,
                                                           ObjectProvider<UserDetailsService> userDetailsService) {
        return new JwtAuthenticationFilter(jwtProvider, userDetailsService.getIfAvailable());
    }

    // =========================================================================
    // 6. Configuración de Beans dependientes de JPA
    // =========================================================================
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "jakarta.persistence.EntityManager")
    static class JpaAuthConfiguration {

        @Bean
        @ConditionalOnMissingBean(UserDetailsService.class)
        public UserDetailsService authUserDetailsService(AuthUserRepository userRepository) {
            return new AuthUserDetailsService(userRepository);
        }

        @Bean
        @ConditionalOnMissingBean(RefreshTokenService.class)
        public RefreshTokenService refreshTokenService(AuthRefreshTokenRepository refreshTokenRepository,
                                                       AuthUserRepository userRepository,
                                                       AuthProperties properties) {
            return new RefreshTokenService(refreshTokenRepository, userRepository, properties.getJwt());
        }

        @Bean
        @ConditionalOnMissingBean(AuthService.class)
        public AuthService authService(AuthenticationManager authenticationManager,
                                       JwtProvider jwtProvider,
                                       RefreshTokenService refreshTokenService,
                                       AuthUserRepository userRepository) {
            return new AuthService(authenticationManager, jwtProvider, refreshTokenService, userRepository);
        }

        @Bean
        @ConditionalOnMissingBean(AuthController.class)
        public AuthController authController(AuthService authService) {
            return new AuthController(authService);
        }

        @Bean
        @ConditionalOnMissingBean(AuditorAware.class)
        public AuditorAware<String> securityAuditorAware() {
            return new SecurityAuditorAware();
        }
    }

    // =========================================================================
    // 7. Authentication Manager por defecto
    // =========================================================================

    /**
     * Expone el {@link AuthenticationManager} predeterminado de Spring Security como Bean.
     *
     * @param configuration Configuración de autenticación de Spring.
     * @return bean {@link AuthenticationManager}.
     * @throws Exception si ocurre un error al inicializar.
     */
    @Bean
    @ConditionalOnMissingBean(AuthenticationManager.class)
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }

    // =========================================================================
    // 8. Rate Limiting Filter
    // =========================================================================

    /**
     * Filtro de limitación de tasa de peticiones con Bucket4j para prevenir ataques de fuerza bruta.
     *
     * @param properties           Propiedades con la capacidad y ventana de tiempo configuradas.
     * @param objectMapperProvider Proveedor opcional del {@link ObjectMapper} de la aplicación.
     * @return bean {@link RateLimitingFilter}.
     */
    @Bean
    @ConditionalOnProperty(prefix = "auth.rate-limit", name = "enabled", havingValue = "true", matchIfMissing = true)
    public RateLimitingFilter rateLimitingFilter(AuthProperties properties,
                                                 ObjectProvider<ObjectMapper> objectMapperProvider) {
        return new RateLimitingFilter(properties.getRateLimit(), objectMapperProvider.getIfAvailable());
    }

    /**
     * Registro del filtro de Rate Limiting con alta precedencia en la ruta configurada (por defecto {@code /api/v1/auth/login}).
     *
     * @param filter     Filtro de Rate Limiting.
     * @param properties Propiedades de configuración.
     * @return bean {@link FilterRegistrationBean}.
     */
    @Bean
    @ConditionalOnBean(RateLimitingFilter.class)
    public FilterRegistrationBean<RateLimitingFilter> rateLimitingFilterRegistration(RateLimitingFilter filter,
                                                                                     AuthProperties properties) {
        FilterRegistrationBean<RateLimitingFilter> registration = new FilterRegistrationBean<>();
        registration.setFilter(filter);
        registration.addUrlPatterns(properties.getRateLimit().getPath());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    // =========================================================================
    // 9. Security Filter Chain por defecto
    // =========================================================================

    /**
     * Cadena de filtros de seguridad por defecto:
     * <ul>
     *     <li>Stateless (sin cookies ni estado en sesión de servidor).</li>
     *     <li>CSRF deshabilitado para APIs REST.</li>
     *     <li>Rutas públicas: {@code /api/v1/auth/login}, {@code /api/v1/auth/refresh}, Swagger, Health.</li>
     *     <li>Cualquier otra petición requiere token Bearer JWT válido.</li>
     * </ul>
     * <p>Puede ser sobreescrito en cualquier proyecto declarando un propio bean {@link SecurityFilterChain}.</p>
     *
     * @param http                 Constructor de seguridad HTTP.
     * @param jwtAuthFilter        Filtro de tokens JWT.
     * @param entryPoint           Manejador de error 401.
     * @param accessDeniedHandler  Manejador de error 403.
     * @return bean {@link SecurityFilterChain}.
     * @throws Exception si falla la configuración.
     */
    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http,
                                                          JwtAuthenticationFilter jwtAuthFilter,
                                                          AuthEntryPointJwt entryPoint,
                                                          AuthAccessDeniedHandler accessDeniedHandler) throws Exception {
        log.info("Auth Starter: Aplicando SecurityFilterChain estándar");

        http
                .csrf(AbstractHttpConfigurer::disable)
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(entryPoint)
                        .accessDeniedHandler(accessDeniedHandler)
                )
                .sessionManagement(sess -> sess.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/v1/auth/login", "/api/v1/auth/refresh").permitAll()
                        .requestMatchers("/swagger-ui/**", "/v3/api-docs/**", "/swagger-ui.html").permitAll()
                        .requestMatchers("/actuator/health").permitAll()
                        .anyRequest().authenticated()
                )
                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
