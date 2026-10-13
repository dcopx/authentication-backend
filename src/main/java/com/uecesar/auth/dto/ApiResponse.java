package com.uecesar.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * Envoltorio genérico estándar para las respuestas HTTP de la API REST.
 *
 * @param <T> Tipo de datos de la carga útil (payload).
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ApiResponse<T> {

    @Builder.Default
    private LocalDateTime timestamp = LocalDateTime.now();

    private int status;
    private String message;
    private T data;

    /**
     * Construye una respuesta exitosa (HTTP 200) con mensaje personalizado y datos.
     *
     * @param data    Carga útil de datos.
     * @param message Mensaje descriptivo del resultado.
     * @param <T>     Tipo de dato del payload.
     * @return Instancia de {@link ApiResponse}.
     */
    public static <T> ApiResponse<T> success(T data, String message) {
        return ApiResponse.<T>builder()
                .status(200)
                .message(message)
                .data(data)
                .build();
    }

    /**
     * Construye una respuesta exitosa (HTTP 200) con datos y mensaje por defecto.
     *
     * @param data Carga útil de datos.
     * @param <T>  Tipo de dato del payload.
     * @return Instancia de {@link ApiResponse}.
     */
    public static <T> ApiResponse<T> success(T data) {
        return success(data, "Operación exitosa");
    }

    /**
     * Construye una respuesta de error con código de estado HTTP y mensaje descriptivo.
     *
     * @param status  Código HTTP (ej. 400, 401, 403, 500).
     * @param message Descripción del error.
     * @param <T>     Tipo genérico de respuesta.
     * @return Instancia de {@link ApiResponse}.
     */
    public static <T> ApiResponse<T> error(int status, String message) {
        return ApiResponse.<T>builder()
                .status(status)
                .message(message)
                .build();
    }

    /**
     * Construye una respuesta de error con código de estado, mensaje y detalles adicionales.
     *
     * @param status  Código HTTP.
     * @param message Descripción del error.
     * @param data    Detalles o errores específicos de validación.
     * @param <T>     Tipo genérico del payload.
     * @return Instancia de {@link ApiResponse}.
     */
    public static <T> ApiResponse<T> error(int status, String message, T data) {
        return ApiResponse.<T>builder()
                .status(status)
                .message(message)
                .data(data)
                .build();
    }
}
