package com.veeteq.auth.authservice.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.veeteq.auth.authservice.entity.AuthUser;
import com.veeteq.auth.authservice.entity.RefreshToken;
import com.veeteq.auth.authservice.rest.dto.LoginRequestDto;
import com.veeteq.auth.authservice.service.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RateLimitingFilterTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    // Atrapy serwisów wymaganych przez kontekst aplikacji
    @MockitoBean
    private AuthenticationManager authenticationManager;

    @MockitoBean
    private AuthUserService authUserService;

    @MockitoBean
    private RefreshTokenService refreshTokenService;

    @MockitoBean
    private AccessTokenService accessTokenService;

    @MockitoBean
    private CookieService cookieService;

    @MockitoBean
    private JwtDecoder jwtDecoder;

    @BeforeEach
    void setUp() {
        var authentication = mock(Authentication.class);
        when(authentication.getName()).thenReturn("testuser");
        when(authenticationManager.authenticate(any())).thenReturn(authentication);

        var authUser = new AuthUser().setId(1L).setUsername("testuser").setEmail("testuser@email.com");
        when(authUserService.findByUsername("testuser")).thenReturn(Optional.of(authUser));

        var accessToken = new AccessTokenResult("mock-jwt-token", Instant.now().plus(1, ChronoUnit.HOURS), List.of("USER_ROLE"));
        when(accessTokenService.issueToken(any(Authentication.class))).thenReturn(accessToken);

        var refreshToken = new RefreshToken().setToken("mock-refresh-token");
        when(refreshTokenService.issueToken(any())).thenReturn(refreshToken);

        var cookie = ResponseCookie.from("refreshToken", "mock-refresh-token").build();
        when(cookieService.createCookie(any())).thenReturn(cookie);
    }

    @Test
    @DisplayName("Should allow requests within rate limit quota (max 5 requests)")
    void shouldAllowRequestsWithinRateLimit() throws Exception {
        String clientIp = "192.168.1.10";
        LoginRequestDto loginRequest = new LoginRequestDto()
                .username("testuser")
                .password("password123");

        // Wykonaj 5 dopuszczalnych próby logowania
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .header("X-Forwarded-For", clientIp)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(loginRequest)))
                    .andExpect(header().exists("X-RateLimit-Remaining"))
                    .andExpect(status().isOk()); // Lub inny oczekiwany status HTTP (nie-429)
        }
    }

    @Test
    @DisplayName("Should return HTTP 429 Too Many Requests when rate limit is exceeded")
    void shouldBlockRequestsExceedingRateLimit() throws Exception {
        String clientIp = "192.168.1.20";
        LoginRequestDto loginRequest = new LoginRequestDto()
                .username("attacker")
                .password("wrongpassword");

        // Wyczyszczenie limitu 5 prób
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .header("X-Forwarded-For", clientIp)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(loginRequest)))
                    .andExpect(status().isOk());
        }

        // 6. próba z tego samego IP powinna zostać zablokowana z kodem HTTP 429
        mockMvc.perform(post("/api/auth/login")
                        .header("X-Forwarded-For", clientIp)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("X-RateLimit-Retry-After-Seconds"))
                .andExpect(content().contentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE))
                .andExpect(jsonPath("$.status", is(429)))
                .andExpect(jsonPath("$.title", is("Too Many Requests")))
                .andExpect(jsonPath("$.detail", notNullValue()));
    }

    @Test
    @DisplayName("Should maintain separate rate limit buckets for different IP addresses")
    void shouldMaintainSeparateBucketsForDifferentIPs() throws Exception {
        String ipUserA = "10.0.0.1";
        String ipUserB = "10.0.0.2";
        LoginRequestDto loginRequest = new LoginRequestDto()
                .username("user")
                .password("password123");

        // Wyczerp limit dla IP Użytkownika A (5 prób)
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .header("X-Forwarded-For", ipUserA)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(loginRequest)))
                    .andExpect(status().isOk());
        }

        // 6. próba dla Użytkownika A wraca z błędem 429
        mockMvc.perform(post("/api/auth/login")
                        .header("X-Forwarded-For", ipUserA)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isTooManyRequests());

        // 1. próba z osobnego IP (Użytkownik B) przechodzi bez przeszkód
        mockMvc.perform(post("/api/auth/login")
                        .header("X-Forwarded-For", ipUserB)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isOk());
    }
}