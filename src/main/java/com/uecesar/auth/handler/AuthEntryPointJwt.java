package com.uecesar.auth.handler;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;
import com.uecesar.auth.dto.ApiResponse;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import java.io.IOException;
import java.io.OutputStream;

/**
 * Manejador de excepciones de autenticación fallida (HTTP 401 Unauthorized).
 * <p>Intercepta las peticiones no autenticadas o con token JWT inválido/expirado/revocado,
 * y devuelve una respuesta estructurada en formato JSON usando {@link ApiResponse}.</p>
 */
public class AuthEntryPointJwt implements AuthenticationEntryPoint {

    private final ObjectMapper mapper;

    public AuthEntryPointJwt() {
        this(null);
    }

    public AuthEntryPointJwt(ObjectMapper mapper) {
        if (mapper != null) {
            this.mapper = mapper;
        } else {
            this.mapper = JsonMapper.builder()
                    .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
                    .build();
        }
    }

    @Override
    public void commence(HttpServletRequest request,
                         HttpServletResponse response,
                         AuthenticationException authException) throws IOException, ServletException {

        ApiResponse<Void> apiResponse = ApiResponse.error(
                HttpStatus.UNAUTHORIZED.value(),
                "No autenticado: Token JWT inválido, expirado, revocado o ausente."
        );

        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);

        try (OutputStream os = response.getOutputStream()) {
            mapper.writeValue(os, apiResponse);
            os.flush();
        }
    }
}
