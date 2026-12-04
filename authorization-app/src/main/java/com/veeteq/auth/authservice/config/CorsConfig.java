package com.veeteq.auth.authservice.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
@EnableConfigurationProperties(CorsProperties.class)
public class CorsConfig {

    /**
     * Configures CORS to support authentication using HttpOnly cookies
     * and custom HTTP headers.
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource(CorsProperties properties) {
        var configuration = new CorsConfiguration();

        if (properties.getAllowedOrigins() != null) {
            configuration.setAllowedOrigins(properties.getAllowedOrigins());
        }

        configuration.setAllowedMethods(properties.getAllowedMethods() != null
                ? properties.getAllowedMethods()
                : List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));

        configuration.setAllowedHeaders(properties.getAllowedHeaders() != null
                ? properties.getAllowedHeaders()
                : List.of(
                "Authorization",
                "Content-Type",
                "X-Requested-With",
                "Accept",
                "Origin",
                "Access-Control-Request-Method",
                "Access-Control-Request-Headers"));

        // Nagłówki widoczne dla frontendu (potrzebne m.in. dla Rate Limitingu i ciasteczek)
        configuration.setExposedHeaders(properties.getExposedHeaders() != null
                ? properties.getExposedHeaders()
                : List.of(
                "X-RateLimit-Remaining",
                "X-RateLimit-Retry-After-Seconds",
                "Set-Cookie",
                "Location"));

        configuration.setAllowCredentials(Boolean.TRUE.equals(properties.getAllowCredentials()));
        configuration.setMaxAge(properties.getMaxAge() != null ? properties.getMaxAge() : 3600L); // Cache CORS preflight responses for 1 hour

        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);

        return source;
    }
}