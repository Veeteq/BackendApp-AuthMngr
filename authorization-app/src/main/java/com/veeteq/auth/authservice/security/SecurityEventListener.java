package com.veeteq.auth.authservice.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.authorization.event.AuthorizationDeniedEvent;
import org.springframework.stereotype.Component;

@Component
public class SecurityEventListener {
    private static final Logger LOGGER = LoggerFactory.getLogger("SECURITY_AUDIT");

    /**
     * Rejestruje pomyślne logowanie użytkownika
     */
    @EventListener
    public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
        var username = event.getAuthentication().getName();
        LOGGER.info("[SECURITY AUDIT] Action=LOGIN_SUCCESS | User='{}' | Details=Successfully authenticated", username);
    }

    /**
     * Rejestruje nieudane próby logowania (np. złe hasło, brak użytkownika)
     */
    @EventListener
    public void onAuthenticationFailure(AbstractAuthenticationFailureEvent event) {
        var username = event.getAuthentication().getName();
        var exceptionMessage = event.getException().getMessage();
        LOGGER.warn("[SECURITY AUDIT] Action=LOGIN_FAILED | User='{}' | Reason='{}'", username, exceptionMessage);
    }

    /**
     * Rejestruje odrzucone próby dostępu z powodu braku uprawnień (403 Forbidden)
     */
    @EventListener
    @SuppressWarnings("rawtypes")
    public void onAuthorizationDenied(AuthorizationDeniedEvent event) {
        var username = event.getAuthentication().get().getName();
        LOGGER.warn("[SECURITY AUDIT] Action=ACCESS_DENIED | User='{}' | Details=Unauthorized attempt to access restricted resource", username);
    }
}
