package com.uecesar.auth.handler;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.uecesar.auth.dto.ApiResponse;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;

import java.io.IOException;
import java.io.OutputStream;

/**
 * Manejador de excepciones de acceso denegado (HTTP 403 Forbidden).
 * <p>Intercepta las peticiones de usuarios autenticados que no poseen las autoridades o roles
 * requeridos (por ejemplo mediante anotaciones {@code @PreAuthorize}), y devuelve una respuesta
 * estructurada en formato JSON usando {@link ApiResponse}.</p>
 */
public class AuthAccessDeniedHandler implements AccessDeniedHandler {

    private final ObjectMapper mapper;

    public AuthAccessDeniedHandler() {
        this(null);
    }

    public AuthAccessDeniedHandler(ObjectMapper mapper) {
        if (mapper != null) {
            this.mapper = mapper;
        } else {
            this.mapper = new ObjectMapper();
            this.mapper.registerModule(new JavaTimeModule());
            this.mapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        }
    }

    @Override
    public void handle(HttpServletRequest request,
                       HttpServletResponse response,
                       AccessDeniedException accessDeniedException) throws IOException, ServletException {

        ApiResponse<Void> apiResponse = ApiResponse.error(
                HttpStatus.FORBIDDEN.value(),
                "Acceso denegado: No posee los permisos necesarios para realizar esta acción."
        );

        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);

        try (OutputStream os = response.getOutputStream()) {
            mapper.writeValue(os, apiResponse);
            os.flush();
        }
    }
}
