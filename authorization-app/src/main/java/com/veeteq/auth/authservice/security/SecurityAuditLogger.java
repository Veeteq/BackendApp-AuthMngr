package com.veeteq.auth.authservice.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.util.Collection;

@Service
public class SecurityAuditLogger {
    private static final Logger LOGGER = LoggerFactory.getLogger("SECURITY_AUDIT");

    /**
     * Rejestruje zmianę ról przypisanych do użytkownika
     */
    public void logRoleChange(Long targetUserId, String targetUsername, Collection<?> newRoles) {
        var actor = getCurrentActor();
        LOGGER.info("[SECURITY AUDIT] Action=ROLES_UPDATED | Actor='{}' | TargetUser='{}' (ID:{}) | NewRoles={}", actor, targetUsername, targetUserId, newRoles);
    }

    /**
     * Rejestruje zmianę statusu konta (włączenie/wyłączenie)
     */
    public void logUserStatusChange(Long targetUserId, String targetUsername, boolean enabled) {
        var actor = getCurrentActor();
        var statusText = enabled ? "ENABLED" : "DISABLED";
        LOGGER.info("[SECURITY AUDIT] Action=USER_STATUS_CHANGED | Actor='{}' | TargetUser='{}' (ID:{}) | Status={}", actor, targetUsername, targetUserId, statusText);
    }

    /**
     * Rejestruje usunięcie konta użytkownika
     */
    public void logUserDeletion(Long targetUserId, String targetUsername) {
        var actor = getCurrentActor();
        LOGGER.warn("[SECURITY AUDIT] Action=USER_DELETED | Actor='{}' | TargetUser='{}' (ID:{})",
                actor, targetUsername, targetUserId);
    }

    private String getCurrentActor() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return (auth != null && auth.isAuthenticated()) ? auth.getName() : "SYSTEM";
    }

}
