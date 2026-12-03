package com.veeteq.auth.authservice.security;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class RateLimiterService {
    // Login limit: max 5 attempts per minute per IP
    private static final int LOGIN_CAPACITY = 5;
    private static final Duration LOGIN_REFILL_DURATION = Duration.ofMinutes(1);

    // General auth limit: max 20 requests per minute per IP
    private static final int DEFAULT_CAPACITY = 20;
    private static final Duration DEFAULT_REFILL_DURATION = Duration.ofMinutes(1);

    private final Map<String, Bucket> loginBuckets = new ConcurrentHashMap<>();
    private final Map<String, Bucket> generalBuckets = new ConcurrentHashMap<>();

    /**
     * Gets or creates a bucket for the login endpoint.
     */
    public Bucket resolveLoginBucket(String ipAddress) {
        return loginBuckets.computeIfAbsent(ipAddress, key -> createBucket(LOGIN_CAPACITY, LOGIN_REFILL_DURATION));
    }

    /**
     * Gets or creates a bucket for the remaining auth endpoints.
     */
    public Bucket resolveGeneralBucket(String ipAddress) {
        return generalBuckets.computeIfAbsent(ipAddress, key -> createBucket(DEFAULT_CAPACITY, DEFAULT_REFILL_DURATION));
    }

    private Bucket createBucket(int capacity, Duration refillDuration) {
        var limit = Bandwidth.builder()
                .capacity(capacity)
                .refillIntervally(capacity, refillDuration)
                .build();

        return Bucket.builder()
                .addLimit(limit)
                .build();
    }
}