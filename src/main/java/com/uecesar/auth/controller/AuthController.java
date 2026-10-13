package com.uecesar.auth.controller;

import com.uecesar.auth.dto.*;
import com.uecesar.auth.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Controlador REST que expone los endpoints estándar del módulo de autenticación:
 * inicio de sesión, refresco de credenciales, logout y consulta de información del usuario activo.
 */
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    /**
     * Endpoint para iniciar sesión con usuario/email y contraseña.
     *
     * @param request Datos de inicio de sesión {@link LoginRequest}.
     * @return {@link ResponseEntity} con {@link ApiResponse} conteniendo el token JWT y el Refresh Token.
     */
    @PostMapping("/login")
    public ResponseEntity<ApiResponse<LoginResponse>> login(@Valid @RequestBody LoginRequest request) {
        LoginResponse response = authService.login(request);
        return ResponseEntity.ok(ApiResponse.success(response, "Inicio de sesión exitoso"));
    }

    /**
     * Endpoint para renovar un token de acceso JWT vencido utilizando un Refresh Token.
     *
     * @param request Datos de refresco {@link TokenRefreshRequest}.
     * @return {@link ResponseEntity} con {@link ApiResponse} conteniendo el nuevo access token.
     */
    @PostMapping("/refresh")
    public ResponseEntity<ApiResponse<TokenRefreshResponse>> refresh(@Valid @RequestBody TokenRefreshRequest request) {
        TokenRefreshResponse response = authService.refreshToken(request);
        return ResponseEntity.ok(ApiResponse.success(response, "Token renovado exitosamente"));
    }

    /**
     * Endpoint para cerrar la sesión del usuario.
     * <p>Invalida el token en la blacklist y remueve los tokens de refresco activos.</p>
     *
     * @param request Petición HTTP para obtener la cabecera {@code Authorization: Bearer <token>}.
     * @return {@link ResponseEntity} confirmando el cierre de sesión.
     */
    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Map<String, String>>> logout(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        authService.logout(authHeader);
        return ResponseEntity.ok(ApiResponse.success(Map.of("status", "logged_out"), "Sesión cerrada exitosamente"));
    }

    /**
     * Endpoint para consultar la información del perfil del usuario actualmente autenticado.
     *
     * @return {@link ResponseEntity} con los datos del usuario logueado {@link UserSummaryResponse}.
     */
    @GetMapping("/me")
    public ResponseEntity<ApiResponse<UserSummaryResponse>> getCurrentUser() {
        UserSummaryResponse response = authService.getCurrentUser();
        return ResponseEntity.ok(ApiResponse.success(response, "Perfil del usuario autenticado"));
    }
}
