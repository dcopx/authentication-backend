package com.uecesar.auth.filter;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;
import com.uecesar.auth.config.properties.RateLimitProperties;
import com.uecesar.auth.dto.ApiResponse;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.lang.NonNull;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Filtro de control de tasa de peticiones (Rate Limiting) basado en el algoritmo Token Bucket (Bucket4j).
 * <p>Protege la ruta configurada (por defecto {@code /api/v1/auth/login}) contra ataques de fuerza bruta,
 * restringiendo el número de intentos por dirección IP del cliente.</p>
 */
@Slf4j
public class RateLimitingFilter extends OncePerRequestFilter {

    private final RateLimitProperties properties;
    private final ObjectMapper mapper;
    private final Map<String, Bucket> bucketCache = new ConcurrentHashMap<>();

    public RateLimitingFilter(RateLimitProperties properties) {
        this(properties, createDefaultMapper());
    }

    public RateLimitingFilter(RateLimitProperties properties, ObjectMapper mapper) {
        this.properties = properties;
        this.mapper = mapper != null ? mapper : createDefaultMapper();
    }

    private static ObjectMapper createDefaultMapper() {
        return JsonMapper.builder()
                .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
                .build();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (!properties.isEnabled()) {
            return true;
        }
        String path = request.getRequestURI();
        return !path.equals(properties.getPath());
    }

    private Bucket createBucket() {
        Bandwidth limit = Bandwidth.builder()
                .capacity(properties.getCapacity())
                .refillGreedy(properties.getCapacity(), Duration.ofMinutes(properties.getDurationMinutes()))
                .build();
        return Bucket.builder().addLimit(limit).build();
    }

    private Bucket resolveBucket(String ip) {
        return bucketCache.computeIfAbsent(ip, k -> createBucket());
    }

    private String getClientIP(HttpServletRequest request) {
        String xfHeader = request.getHeader("X-Forwarded-For");
        if (xfHeader == null || xfHeader.isBlank()) {
            return request.getRemoteAddr();
        }
        return xfHeader.split(",")[0].trim();
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        String ip = getClientIP(request);
        Bucket bucket = resolveBucket(ip);
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1);

        if (probe.isConsumed()) {
            response.setHeader("X-Rate-Limit-Remaining", String.valueOf(probe.getRemainingTokens()));
            filterChain.doFilter(request, response);
        } else {
            long waitForRefill = probe.getNanosToWaitForRefill() / 1_000_000_000;
            response.setHeader("X-Rate-Limit-Retry-After-Seconds", String.valueOf(waitForRefill));
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);

            ApiResponse<Void> errorResponse = ApiResponse.error(
                    HttpStatus.TOO_MANY_REQUESTS.value(),
                    "Demasiados intentos. Por favor, espere " + waitForRefill + " segundos antes de reintentar."
            );
            mapper.writeValue(response.getOutputStream(), errorResponse);
        }
    }
}
