package com.uecesar.test;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Aplicación de prueba simulada para verificar la auto-configuración del starter
 * desde un paquete externo (como lo haría un proyecto consumidor real).
 */
@SpringBootApplication
public class TestApplication {
    public static void main(String[] args) {
        SpringApplication.run(TestApplication.class, args);
    }
}
