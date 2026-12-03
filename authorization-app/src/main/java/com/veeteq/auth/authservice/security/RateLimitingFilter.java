package com.veeteq.auth.authservice.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.veeteq.auth.authservice.rest.dto.ProblemDto;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.URI;

@Component
public class RateLimitingFilter extends OncePerRequestFilter {

    private final RateLimiterService rateLimiterService;
    private final ObjectMapper objectMapper;

    public RateLimitingFilter(RateLimiterService rateLimiterService, ObjectMapper objectMapper) {
        this.rateLimiterService = rateLimiterService;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        var path = request.getRequestURI();

        // Apply rate limiting only to sensitive auth endpoints
        if (path.startsWith("/api/auth/")) {
            String clientIp = extractClientIp(request);

            var bucket = path.equals("/api/auth/login") ? rateLimiterService.resolveLoginBucket(clientIp) : rateLimiterService.resolveGeneralBucket(clientIp);
            var probe = bucket.tryConsumeAndReturnRemaining(1);

            if (!probe.isConsumed()) {
                long waitForRefillSeconds = probe.getNanosToWaitForRefill() / 1_000_000_000;

                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
                response.setHeader("X-RateLimit-Retry-After-Seconds", String.valueOf(waitForRefillSeconds));

                // Prepare a consistent RFC 7807 Problem Detail JSON response
                var body = new ProblemDto()
                        //.type(new URI("urn:problem:too-many-requests"))
                        .type(URI.create("urn:problem:too-many-requests"))
                        .title("Too Many Requests")
                        .status(429)
                        .detail("You have exhausted your API request quota. Try again in " + waitForRefillSeconds + " seconds.")
                        .instance(path);
                objectMapper.writeValue(response.getOutputStream(), body);
                return;
            }

            // Add a header indicating the number of remaining requests
            response.setHeader("X-RateLimit-Remaining", String.valueOf(probe.getRemainingTokens()));
        }
        filterChain.doFilter(request, response);
    }

    /**
     * Extracts the client IP address, taking the Nginx proxy into account
     * via the X-Forwarded-For header.
     */
    private String extractClientIp(HttpServletRequest request) {
        String xfHeader = request.getHeader("X-Forwarded-For");
        if (xfHeader == null || xfHeader.isEmpty()) {
            return request.getRemoteAddr();
        }
        return xfHeader.split(",")[0].trim();
    }
}